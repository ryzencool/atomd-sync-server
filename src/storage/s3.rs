//! S3-compatible object storage (AWS S3, Cloudflare R2, MinIO, Aliyun OSS,
//! Backblaze B2…), signed with AWS Signature V4. Objects are addressed by
//! the upload ID the database assigns (`{prefix}{uuid}`): never by a
//! client's key. The endpoint and credentials come from the operator's
//! environment.
//!
//! The server itself only checks, measures and removes objects, on
//! `ATOMD_S3_ENDPOINT` (which may be the provider's internal address).
//! The bytes go between the devices and the bucket directly, through
//! URLs presigned for `ATOMD_S3_PUBLIC_ENDPOINT`: an upload's fixes its
//! length and refuses to overwrite where the storage can.
use super::Landed;
use crate::Result;
use axum::{body::Bytes, http::StatusCode};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use reqwest::{Client, Method, Response};
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime};
use uuid::Uuid;

/// How an upload URL keeps an object from being written twice.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum NoOverwrite {
    /// `If-None-Match: *`: AWS S3, Cloudflare R2, MinIO.
    IfNoneMatch,
    /// `x-oss-forbid-overwrite: true`: Aliyun OSS.
    Oss,
    /// Neither (a storage that refuses both): every upload still has a
    /// fresh name, so only a second upload of the same object could.
    Off,
}

/// Where and as whom: `ATOMD_S3_*`.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Config {
    /// `https://s3.us-east-1.amazonaws.com`, `http://minio:9000`: where
    /// the server reaches the bucket.
    pub endpoint: String,
    /// Where the devices reach it, if not there (Aliyun OSS: the public
    /// address, the server on the free internal one). Empty: `endpoint`.
    pub public_endpoint: String,
    pub bucket: String,
    /// Empty: inferred from an AWS or OSS host, else `us-east-1` (R2: `auto`).
    pub region: String,
    /// Folder in the bucket, `atomd/` or empty.
    pub prefix: String,
    pub access_key: String,
    pub secret_key: String,
    /// `endpoint/bucket/key` rather than `bucket.endpoint/key`; always for
    /// an IP address, `localhost` or a host without a dot (a container's).
    pub path_style: bool,
    /// None: `Oss` on an `aliyuncs.com` host, else `IfNoneMatch`.
    pub no_overwrite: Option<NoOverwrite>,
}

/// One address of the bucket.
#[derive(Clone, Debug)]
struct Endpoint {
    /// `https://bucket.host` or `http://host:9000`.
    origin: String,
    host: String,
    /// `/bucket` (path style) or empty, then the endpoint's own path.
    base: String,
}

impl Endpoint {
    fn new(endpoint: &str, bucket: &str, path_style: bool, var: &str) -> Result2<(Self, String)> {
        let url: reqwest::Url = endpoint
            .trim()
            .parse()
            .map_err(|_| format!("{var} is not a URL"))?;
        if !matches!(url.scheme(), "http" | "https") || url.query().is_some() {
            return Err(format!("{var}: an http:// or https:// address"));
        }
        let endpoint_host = url.host_str().ok_or_else(|| format!("{var} has no host"))?;
        let ip =
            endpoint_host.starts_with('[') || endpoint_host.parse::<std::net::Ipv4Addr>().is_ok();
        let path_style =
            path_style || ip || endpoint_host == "localhost" || !endpoint_host.contains('.');
        let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
        let endpoint_path = url.path().trim_end_matches('/').to_owned();
        let (host, base) = if path_style {
            (
                format!("{endpoint_host}{port}"),
                format!("{endpoint_path}/{bucket}"),
            )
        } else if endpoint_host.starts_with(&format!("{bucket}.")) {
            (format!("{endpoint_host}{port}"), endpoint_path)
        } else {
            (format!("{bucket}.{endpoint_host}{port}"), endpoint_path)
        };
        Ok((
            Self {
                origin: format!("{}://{host}", url.scheme()),
                host,
                base,
            },
            endpoint_host.to_owned(),
        ))
    }
}

type Result2<T> = std::result::Result<T, String>;

#[derive(Clone)]
pub(crate) struct S3 {
    client: Client,
    /// The server's way to the bucket.
    inner: Endpoint,
    /// The devices'.
    public: Endpoint,
    prefix: String,
    region: String,
    access_key: String,
    secret_key: String,
    no_overwrite: NoOverwrite,
}

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

impl S3 {
    pub fn new(cfg: Config) -> Result2<Self> {
        let bucket = cfg.bucket.trim();
        if bucket.is_empty()
            || !bucket
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
        {
            return Err("ATOMD_S3_BUCKET: a bucket name".into());
        }
        let (inner, endpoint_host) =
            Endpoint::new(&cfg.endpoint, bucket, cfg.path_style, "ATOMD_S3_ENDPOINT")?;
        let public = match cfg.public_endpoint.trim() {
            "" => inner.clone(),
            public => Endpoint::new(public, bucket, cfg.path_style, "ATOMD_S3_PUBLIC_ENDPOINT")?.0,
        };
        if cfg.access_key.trim().is_empty() || cfg.secret_key.is_empty() {
            return Err("set ATOMD_S3_ACCESS_KEY and ATOMD_S3_SECRET_KEY".into());
        }
        let prefix = cfg.prefix.trim().trim_matches('/');
        if prefix
            .split('/')
            .any(|p| p.is_empty() || p == "." || p == "..")
            && !prefix.is_empty()
            || !prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._/".contains(&b))
        {
            return Err("ATOMD_S3_PREFIX: folders of letters, digits, - . _".into());
        }
        let region = match cfg.region.trim() {
            "" => infer_region(&endpoint_host).unwrap_or_else(|| "us-east-1".into()),
            r => r.to_owned(),
        };
        let oss = endpoint_host.ends_with(".aliyuncs.com");
        let client = crate::http_client()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(120))
            .build()
            .map_err(|e| format!("S3 client: {e}"))?;
        Ok(Self {
            client,
            inner,
            public,
            prefix: if prefix.is_empty() {
                String::new()
            } else {
                format!("{prefix}/")
            },
            region,
            access_key: cfg.access_key.trim().to_owned(),
            secret_key: cfg.secret_key,
            no_overwrite: cfg.no_overwrite.unwrap_or(if oss {
                NoOverwrite::Oss
            } else {
                NoOverwrite::IfNoneMatch
            }),
        })
    }

    /// Writes, reads back and checks a small object, so that a wrong
    /// address, bucket or key shows when the server starts rather than at
    /// a device's first upload; then writes it again as an upload URL
    /// would, which must be refused, else says the storage would let an
    /// old URL overwrite a stored object.
    pub async fn check(&self) -> Result2<()> {
        let name = format!("{}atomd-check", self.prefix);
        let probe = Bytes::from_static(b"atomd-sync-server storage check");
        let put = self
            .send(Method::PUT, &name, Some(probe.clone()), &[])
            .await?;
        if !put.status().is_success() {
            return Err(failure("writing", put).await);
        }
        let get = self.send(Method::GET, &name, None, &[]).await?;
        if !get.status().is_success() {
            return Err(failure("reading", get).await);
        }
        match get.bytes().await {
            Ok(body) if body == probe => {}
            _ => return Err("S3 storage: what was written did not read back the same".into()),
        }
        let Some(guard) = self.guard() else {
            return Ok(());
        };
        let again = self.send(Method::PUT, &name, Some(probe), &[guard]).await?;
        if again.status().is_success() && version(again.headers()).is_some() {
            // Aliyun OSS ignores its header in a versioned bucket.
            eprintln!(
                "S3 storage: versioned. A write over a stored file makes a new version; \
                 downloads stay on the version that was made ready."
            );
        } else if again.status().is_success() {
            eprintln!(
                "S3 storage: it overwrote an object despite {}. An upload URL still valid \
                 could then replace a stored file with another copy; set \
                 ATOMD_S3_NO_OVERWRITE to what this storage supports.",
                guard.0
            );
        }
        Ok(())
    }

    /// The header that makes a write fail when the object exists.
    fn guard(&self) -> Option<(&'static str, &'static str)> {
        match self.no_overwrite {
            NoOverwrite::IfNoneMatch => Some(("if-none-match", "*")),
            NoOverwrite::Oss => Some(("x-oss-forbid-overwrite", "true")),
            NoOverwrite::Off => None,
        }
    }

    /// Signs and sends a request for the object `name` (already prefixed)
    /// to the server's address.
    async fn send(
        &self,
        method: Method,
        name: &str,
        body: Option<Bytes>,
        extra: &[(&str, &str)],
    ) -> Result2<Response> {
        let path = format!("{}/{}", self.inner.base, encode(name));
        let payload = match &body {
            Some(data) => hex::encode(Sha256::digest(data)),
            None => EMPTY_SHA256.to_owned(),
        };
        let date = amz_date(SystemTime::now());
        let mut headers = vec![
            ("host", self.inner.host.as_str()),
            ("x-amz-content-sha256", payload.as_str()),
            ("x-amz-date", date.as_str()),
        ];
        headers.extend_from_slice(extra);
        let auth = authorization(&Signing {
            method: method.as_str(),
            path: &path,
            query: "",
            headers: &headers,
            payload: &payload,
            access_key: &self.access_key,
            secret_key: &self.secret_key,
            region: &self.region,
            date: &date,
        });
        let mut req = self
            .client
            .request(method, format!("{}{path}", self.inner.origin))
            .header("authorization", auth)
            .header("x-amz-content-sha256", &payload)
            .header("x-amz-date", &date);
        for (name, value) in extra {
            req = req.header(*name, *value);
        }
        if let Some(data) = body {
            req = req
                .header("content-type", "application/octet-stream")
                .body(data);
        }
        req.send()
            .await
            .map_err(|e| format!("S3 storage unreachable: {e}"))
    }

    fn name(&self, id: Uuid) -> String {
        format!("{}{id}", self.prefix)
    }

    /// What is stored as the upload `id`; `None`: nothing there.
    pub async fn landed(&self, id: Uuid) -> Result<Option<Landed>> {
        let head = self
            .send(Method::HEAD, &self.name(id), None, &[])
            .await
            .map_err(|e| {
                eprintln!("{e}");
                DOWN
            })?;
        if head.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !head.status().is_success() {
            eprintln!("{}", failure("measuring", head).await);
            return Err(DOWN);
        }
        let size = head
            .headers()
            .get("content-length")
            .and_then(|h| h.to_str().ok()?.parse().ok())
            .ok_or(DOWN)?;
        let version = version(head.headers());
        Ok(Some(Landed { size, version }))
    }

    /// Removes the upload `id`; gone already is fine.
    pub async fn remove(&self, id: Uuid) -> Result<()> {
        let response = self
            .send(Method::DELETE, &self.name(id), None, &[])
            .await
            .map_err(|e| {
                eprintln!("{e}");
                DOWN
            })?;
        if !(response.status().is_success() || response.status() == reqwest::StatusCode::NOT_FOUND)
        {
            eprintln!("{}", failure("removing", response).await);
            return Err(DOWN);
        }
        Ok(())
    }

    /// A URL a device PUTs the upload `id` of `size` bytes to, valid
    /// `seconds` from `now`, and the headers it must send with it (all
    /// signed: the length, and that nothing is there yet).
    pub fn upload(
        &self,
        id: Uuid,
        size: u64,
        now: SystemTime,
        seconds: u64,
    ) -> (String, Vec<(String, String)>) {
        let mut headers = vec![("content-length".to_owned(), size.to_string())];
        if let Some((name, value)) = self.guard() {
            headers.push((name.to_owned(), value.to_owned()));
        }
        let url = self.presign("PUT", id, None, now, seconds, &headers);
        (url, headers)
    }

    /// A URL a device GETs the upload `id` from, valid `seconds` from
    /// `now`: its `version`, when the bucket keeps versions.
    pub fn download(
        &self,
        id: Uuid,
        version: Option<&str>,
        now: SystemTime,
        seconds: u64,
    ) -> String {
        self.presign("GET", id, version, now, seconds, &[])
    }

    fn presign(
        &self,
        method: &str,
        id: Uuid,
        version: Option<&str>,
        now: SystemTime,
        seconds: u64,
        headers: &[(String, String)],
    ) -> String {
        presigned(&Presign {
            origin: &self.public.origin,
            host: &self.public.host,
            path: &format!("{}/{}", self.public.base, encode(&self.name(id))),
            method,
            version,
            headers,
            access_key: &self.access_key,
            secret_key: &self.secret_key,
            region: &self.region,
            date: &amz_date(now),
            seconds,
        })
    }
}

/// The version a versioned bucket says it keeps an object as. "null":
/// written while versioning was off, no version to name.
fn version(headers: &reqwest::header::HeaderMap) -> Option<String> {
    ["x-amz-version-id", "x-oss-version-id"]
        .iter()
        .find_map(|name| headers.get(*name)?.to_str().ok())
        .filter(|v| !v.is_empty() && *v != "null" && v.len() <= 1024)
        .map(str::to_owned)
}

fn amz_date(at: SystemTime) -> String {
    DateTime::<Utc>::from(at)
        .format("%Y%m%dT%H%M%SZ")
        .to_string()
}

/// What a refusal says, for the operator's log: the status and the
/// storage's error code, never the request's credentials.
async fn failure(what: &str, response: Response) -> String {
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    let code = body
        .split_once("<Code>")
        .and_then(|(_, rest)| rest.split_once("</Code>"))
        .map(|(code, _)| code.to_owned());
    match code {
        Some(code) => format!("S3 storage refused {what}: {status} {code}"),
        None => format!("S3 storage refused {what}: {status}"),
    }
}

const DOWN: StatusCode = StatusCode::SERVICE_UNAVAILABLE;

/// `s3.eu-west-1.amazonaws.com`, `s3-eu-west-1.amazonaws.com`;
/// `oss-cn-heyuan.aliyuncs.com`, `oss-cn-heyuan-internal.aliyuncs.com`.
fn infer_region(host: &str) -> Option<String> {
    if let Some(rest) = host.strip_suffix(".aliyuncs.com") {
        let region = rest.rsplit('.').next()?;
        let region = region.strip_suffix("-internal").unwrap_or(region);
        return region.starts_with("oss-").then(|| region.to_owned());
    }
    let rest = host.strip_suffix(".amazonaws.com")?;
    let region = rest
        .rsplit('.')
        .next()?
        .trim_start_matches("s3-")
        .trim_start_matches("s3");
    (!region.is_empty() && region != "s3").then(|| region.to_owned())
}

/// RFC 3986 unreserved characters kept, `/` kept between folders.
fn encode(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// A query string value: RFC 3986 unreserved characters kept, `/` too
/// encoded.
fn encode_value(value: &str) -> String {
    encode(value).replace('/', "%2F")
}

struct Signing<'a> {
    method: &'a str,
    /// Already encoded.
    path: &'a str,
    /// The canonical query string: encoded, sorted, `&`-joined.
    query: &'a str,
    /// Every header signed, lowercase names.
    headers: &'a [(&'a str, &'a str)],
    payload: &'a str,
    access_key: &'a str,
    secret_key: &'a str,
    region: &'a str,
    /// `20130524T000000Z`.
    date: &'a str,
}

fn mac(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut h = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    h.update(message);
    h.finalize().into_bytes().to_vec()
}

/// `{day}/{region}/s3/aws4_request`.
fn scope(s: &Signing) -> String {
    format!("{}/{}/s3/aws4_request", &s.date[..8], s.region)
}

/// The headers signed (`host;x-amz-date`) and the signature.
fn sign(s: &Signing) -> (String, String) {
    let mut headers: Vec<(String, String)> = s
        .headers
        .iter()
        .map(|(k, v)| {
            (
                k.to_ascii_lowercase(),
                v.split_whitespace().collect::<Vec<_>>().join(" "),
            )
        })
        .collect();
    headers.sort();
    let signed = headers
        .iter()
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let canonical_headers: String = headers.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let path = if s.path.is_empty() { "/" } else { s.path };
    let canonical = format!(
        "{}\n{path}\n{}\n{canonical_headers}\n{signed}\n{}",
        s.method, s.query, s.payload
    );
    let day = &s.date[..8];
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        s.date,
        scope(s),
        hex::encode(Sha256::digest(canonical.as_bytes()))
    );
    let mut key = mac(format!("AWS4{}", s.secret_key).as_bytes(), day.as_bytes());
    for part in [s.region, "s3", "aws4_request"] {
        key = mac(&key, part.as_bytes());
    }
    (signed, hex::encode(mac(&key, to_sign.as_bytes())))
}

fn authorization(s: &Signing) -> String {
    let (signed, signature) = sign(s);
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{},SignedHeaders={signed},Signature={signature}",
        s.access_key,
        scope(s)
    )
}

/// A URL signed in its query (AWS "query string authentication").
struct Presign<'a> {
    origin: &'a str,
    host: &'a str,
    /// Already encoded.
    path: &'a str,
    method: &'a str,
    /// `versionId`: this version of the object.
    version: Option<&'a str>,
    /// Signed besides `host`: the request must carry them as they are.
    headers: &'a [(String, String)],
    access_key: &'a str,
    secret_key: &'a str,
    region: &'a str,
    date: &'a str,
    seconds: u64,
}

fn presigned(p: &Presign) -> String {
    let mut headers: Vec<(&str, &str)> = vec![("host", p.host)];
    headers.extend(p.headers.iter().map(|(k, v)| (k.as_str(), v.as_str())));
    let mut names: Vec<String> = headers
        .iter()
        .map(|(k, _)| k.to_ascii_lowercase())
        .collect();
    names.sort();
    let scope = format!("{}/{}/s3/aws4_request", &p.date[..8], p.region);
    // Already in the order of their names, as the canonical query wants
    // ("versionId" sorts after "X-Amz-*").
    let mut query = vec![
        ("X-Amz-Algorithm", "AWS4-HMAC-SHA256".to_owned()),
        ("X-Amz-Credential", format!("{}/{scope}", p.access_key)),
        ("X-Amz-Date", p.date.to_owned()),
        ("X-Amz-Expires", p.seconds.to_string()),
        ("X-Amz-SignedHeaders", names.join(";")),
    ];
    if let Some(version) = p.version {
        query.push(("versionId", version.to_owned()));
    }
    let query = query
        .iter()
        .map(|(k, v)| format!("{k}={}", encode_value(v)))
        .collect::<Vec<_>>()
        .join("&");
    let (_, signature) = sign(&Signing {
        method: p.method,
        path: p.path,
        query: &query,
        headers: &headers,
        payload: "UNSIGNED-PAYLOAD",
        access_key: p.access_key,
        secret_key: p.secret_key,
        region: p.region,
        date: p.date,
    });
    format!("{}{}?{query}&X-Amz-Signature={signature}", p.origin, p.path)
}

/// What a bucket checks of a presigned request (the tests' S3 double):
/// the signature over the headers it names, under `secret`, and that it
/// has not run out by `now`.
#[cfg(test)]
pub(crate) fn presigned_valid(
    method: &str,
    host: &str,
    path: &str,
    query: &str,
    headers: &axum::http::HeaderMap,
    secret: &str,
    now: SystemTime,
) -> bool {
    let decode = |v: &str| v.replace("%2F", "/").replace("%3B", ";");
    let mut pairs: Vec<(&str, &str)> = query.split('&').filter_map(|p| p.split_once('=')).collect();
    let field = |name: &str| pairs.iter().find(|(k, _)| *k == name).map(|(_, v)| *v);
    let (Some(signature), Some(date), Some(seconds), Some(names), Some(credential)) = (
        field("X-Amz-Signature"),
        field("X-Amz-Date"),
        field("X-Amz-Expires").and_then(|s| s.parse::<i64>().ok()),
        field("X-Amz-SignedHeaders").map(decode),
        field("X-Amz-Credential").map(decode),
    ) else {
        return false;
    };
    let (signature, date) = (signature.to_owned(), date.to_owned());
    let Ok(signed_at) = chrono::NaiveDateTime::parse_from_str(&date, "%Y%m%dT%H%M%SZ") else {
        return false;
    };
    let deadline = signed_at.and_utc() + chrono::Duration::seconds(seconds);
    if DateTime::<Utc>::from(now) >= deadline {
        return false;
    }
    let Some(region) = credential.split('/').nth(2).map(str::to_owned) else {
        return false;
    };
    pairs.retain(|(k, _)| *k != "X-Amz-Signature");
    pairs.sort();
    let canonical = pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let mut values = Vec::new();
    for name in names.split(';') {
        let value = if name == "host" {
            host.to_owned()
        } else {
            match headers.get(name).and_then(|v| v.to_str().ok()) {
                Some(v) => v.to_owned(),
                None => return false,
            }
        };
        values.push((name.to_owned(), value));
    }
    let values: Vec<(&str, &str)> = values
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let (_, expected) = sign(&Signing {
        method,
        path,
        query: &canonical,
        headers: &values,
        payload: "UNSIGNED-PAYLOAD",
        access_key: "",
        secret_key: secret,
        region: &region,
        date: &date,
    });
    expected == signature
}

#[cfg(test)]
mod tests {
    use super::*;

    /// "Example: GET Object" of AWS's Signature V4 documentation.
    #[test]
    fn aws_get_object_vector() {
        let auth = authorization(&Signing {
            method: "GET",
            path: "/test.txt",
            query: "",
            headers: &[
                ("host", "examplebucket.s3.amazonaws.com"),
                ("range", "bytes=0-9"),
                ("x-amz-content-sha256", EMPTY_SHA256),
                ("x-amz-date", "20130524T000000Z"),
            ],
            payload: EMPTY_SHA256,
            access_key: "AKIAIOSFODNN7EXAMPLE",
            secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            region: "us-east-1",
            date: "20130524T000000Z",
        });
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,\
             SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,\
             Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
    }

    /// "Example: PUT Object": an encoded `$` and a real payload hash.
    #[test]
    fn aws_put_object_vector() {
        let payload = hex::encode(Sha256::digest(b"Welcome to Amazon S3."));
        let auth = authorization(&Signing {
            method: "PUT",
            path: &format!("/{}", encode("test$file.text")),
            query: "",
            headers: &[
                ("date", "Fri, 24 May 2013 00:00:00 GMT"),
                ("host", "examplebucket.s3.amazonaws.com"),
                ("x-amz-content-sha256", &payload),
                ("x-amz-date", "20130524T000000Z"),
                ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
            ],
            payload: &payload,
            access_key: "AKIAIOSFODNN7EXAMPLE",
            secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            region: "us-east-1",
            date: "20130524T000000Z",
        });
        assert!(
            auth.ends_with(
                "Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"
            ),
            "{auth}"
        );
    }

    /// "Example: GET Object" of AWS's query string authentication
    /// (presigned URL) documentation, a day long.
    #[test]
    fn aws_presigned_get_vector() {
        let url = presigned(&Presign {
            origin: "https://examplebucket.s3.amazonaws.com",
            host: "examplebucket.s3.amazonaws.com",
            path: "/test.txt",
            method: "GET",
            version: None,
            headers: &[],
            access_key: "AKIAIOSFODNN7EXAMPLE",
            secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            region: "us-east-1",
            date: "20130524T000000Z",
            seconds: 86400,
        });
        assert_eq!(
            url,
            "https://examplebucket.s3.amazonaws.com/test.txt\
             ?X-Amz-Algorithm=AWS4-HMAC-SHA256\
             &X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request\
             &X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host\
             &X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
        );
    }

    /// An upload URL signs its length and its no-overwrite header, on the
    /// public address; the server's own requests use the internal one.
    #[test]
    fn upload_urls_sign_length_and_guard() {
        let mut cfg = config(
            "https://oss-cn-heyuan-internal.aliyuncs.com",
            "notes",
            false,
        );
        cfg.public_endpoint = "https://oss-cn-heyuan.aliyuncs.com".into();
        let oss = S3::new(cfg).unwrap();
        assert_eq!(oss.region, "oss-cn-heyuan");
        assert_eq!(oss.inner.host, "notes.oss-cn-heyuan-internal.aliyuncs.com");
        let id = Uuid::nil();
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let (url, headers) = oss.upload(id, 300, now, 900);
        assert_eq!(
            headers,
            [
                ("content-length".to_owned(), "300".to_owned()),
                ("x-oss-forbid-overwrite".to_owned(), "true".to_owned())
            ]
        );
        assert!(url.starts_with(&format!(
            "https://notes.oss-cn-heyuan.aliyuncs.com/atomd/{id}?X-Amz-Algorithm="
        )));
        assert!(url.contains(
            "&X-Amz-Expires=900&X-Amz-SignedHeaders=content-length%3Bhost%3Bx-oss-forbid-overwrite&"
        ));
        let aws = S3::new(config("https://s3.eu-west-1.amazonaws.com", "notes", false)).unwrap();
        let (url, headers) = aws.upload(id, 5, now, 60);
        assert_eq!(headers[1], ("if-none-match".to_owned(), "*".to_owned()));
        assert!(url.contains("X-Amz-SignedHeaders=content-length%3Bhost%3Bif-none-match&"));
        let get = aws.download(id, None, now, 60);
        assert!(get.contains("X-Amz-SignedHeaders=host&X-Amz-Signature="));
        // A version is named in the signed query, after the X-Amz-* ones.
        let pinned = aws.download(id, Some("3/L4kqtJl+0"), now, 60);
        assert!(
            pinned.contains("X-Amz-SignedHeaders=host&versionId=3%2FL4kqtJl%2B0&X-Amz-Signature=")
        );
        let mut off = config("http://minio:9000", "notes", false);
        off.no_overwrite = Some(NoOverwrite::Off);
        assert_eq!(S3::new(off).unwrap().upload(id, 5, now, 60).1.len(), 1);
    }

    fn config(endpoint: &str, bucket: &str, path_style: bool) -> Config {
        Config {
            endpoint: endpoint.into(),
            public_endpoint: String::new(),
            bucket: bucket.into(),
            region: String::new(),
            prefix: "atomd/".into(),
            access_key: "id".into(),
            secret_key: "secret".into(),
            path_style,
            no_overwrite: None,
        }
    }

    #[test]
    fn addresses() {
        let aws = S3::new(config("https://s3.eu-west-1.amazonaws.com", "notes", false)).unwrap();
        assert_eq!(
            (aws.inner.origin.as_str(), aws.inner.base.as_str()),
            ("https://notes.s3.eu-west-1.amazonaws.com", "")
        );
        assert_eq!(
            (aws.region.as_str(), aws.prefix.as_str()),
            ("eu-west-1", "atomd/")
        );
        assert_eq!(aws.public.origin, aws.inner.origin);
        let minio = S3::new(config("http://minio:9000", "notes", false)).unwrap();
        assert_eq!(
            (minio.inner.origin.as_str(), minio.inner.base.as_str()),
            ("http://minio:9000", "/notes")
        );
        assert_eq!(minio.inner.host, "minio:9000");
        assert_eq!(minio.no_overwrite, NoOverwrite::IfNoneMatch);
        let ip = S3::new(config("http://192.168.1.5:9000/", "notes", false)).unwrap();
        assert_eq!(ip.inner.base, "/notes");
        let r2 = S3::new(config(
            "https://acct.r2.cloudflarestorage.com",
            "notes",
            true,
        ))
        .unwrap();
        assert_eq!(
            (r2.inner.origin.as_str(), r2.inner.base.as_str()),
            ("https://acct.r2.cloudflarestorage.com", "/notes")
        );
        assert_eq!(r2.region, "us-east-1");
        let own = S3::new(config("https://notes.example.com", "notes", false)).unwrap();
        assert_eq!(own.inner.host, "notes.example.com");
        let oss = S3::new(config("https://oss-cn-heyuan.aliyuncs.com", "notes", false)).unwrap();
        assert_eq!(oss.no_overwrite, NoOverwrite::Oss);
        let mut public = config("http://minio:9000", "notes", false);
        public.public_endpoint = "https://files.example.com".into();
        let public = S3::new(public).unwrap();
        assert_eq!(public.public.origin, "https://notes.files.example.com");
        for bad in [
            config("ftp://x", "notes", false),
            config("https://x.com", "", false),
            config("https://x.com", "a/b", false),
        ] {
            assert!(S3::new(bad).is_err());
        }
        let mut bad_public = config("https://x.com", "notes", false);
        bad_public.public_endpoint = "ftp://y".into();
        assert!(S3::new(bad_public).is_err());
        let mut prefix = config("https://x.com", "notes", false);
        prefix.prefix = "a/../b".into();
        assert!(S3::new(prefix).is_err());
        assert_eq!(encode("a b/c$"), "a%20b/c%24");
    }
}
