//! S3-compatible object storage (AWS S3, Cloudflare R2, MinIO, Aliyun OSS,
//! Backblaze B2…), signed with AWS Signature V4. Objects are addressed by
//! the upload ID PostgreSQL assigns (`{prefix}{uuid}`): never by a client's
//! key. The endpoint and credentials come from the operator's environment.
use crate::Result;
use axum::{body::Bytes, http::StatusCode};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use reqwest::{Client, Method, Response};
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime};
use uuid::Uuid;

/// Where and as whom: `ATOMD_S3_*`.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Config {
    /// `https://s3.us-east-1.amazonaws.com`, `http://minio:9000`.
    pub endpoint: String,
    pub bucket: String,
    /// Empty: inferred from an AWS host, else `us-east-1` (R2: `auto`).
    pub region: String,
    /// Folder in the bucket, `atomd/` or empty.
    pub prefix: String,
    pub access_key: String,
    pub secret_key: String,
    /// `endpoint/bucket/key` rather than `bucket.endpoint/key`; always for
    /// an IP address, `localhost` or a host without a dot (a container's).
    pub path_style: bool,
}

#[derive(Clone)]
pub(crate) struct S3 {
    client: Client,
    /// `https://bucket.host` or `http://host:9000`.
    origin: String,
    host: String,
    /// `/bucket` (path style) or empty, then the endpoint's own path.
    base: String,
    prefix: String,
    region: String,
    access_key: String,
    secret_key: String,
}

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

impl S3 {
    pub fn new(cfg: Config) -> std::result::Result<Self, String> {
        let url: reqwest::Url = cfg
            .endpoint
            .trim()
            .parse()
            .map_err(|_| "ATOMD_S3_ENDPOINT is not a URL")?;
        if !matches!(url.scheme(), "http" | "https") || url.query().is_some() {
            return Err("ATOMD_S3_ENDPOINT: an http:// or https:// address".into());
        }
        let endpoint_host = url.host_str().ok_or("ATOMD_S3_ENDPOINT has no host")?;
        let bucket = cfg.bucket.trim();
        if bucket.is_empty()
            || !bucket
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
        {
            return Err("ATOMD_S3_BUCKET: a bucket name".into());
        }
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
        let ip =
            endpoint_host.starts_with('[') || endpoint_host.parse::<std::net::Ipv4Addr>().is_ok();
        let path_style =
            cfg.path_style || ip || endpoint_host == "localhost" || !endpoint_host.contains('.');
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
        let region = match cfg.region.trim() {
            "" => infer_region(endpoint_host).unwrap_or_else(|| "us-east-1".into()),
            r => r.to_owned(),
        };
        let client = crate::http_client()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(120))
            .build()
            .map_err(|e| format!("S3 client: {e}"))?;
        Ok(Self {
            client,
            origin: format!("{}://{host}", url.scheme()),
            host,
            base,
            prefix: if prefix.is_empty() {
                String::new()
            } else {
                format!("{prefix}/")
            },
            region,
            access_key: cfg.access_key.trim().to_owned(),
            secret_key: cfg.secret_key,
        })
    }

    /// Writes, reads back and checks a small object, so that a wrong
    /// address, bucket or key shows when the server starts rather than at
    /// a device's first upload.
    pub async fn check(&self) -> std::result::Result<(), String> {
        let name = format!("{}atomd-check", self.prefix);
        let probe = Bytes::from_static(b"atomd-sync-server storage check");
        let put = self.send(Method::PUT, &name, Some(probe.clone())).await?;
        if !put.status().is_success() {
            return Err(failure("writing", put).await);
        }
        let get = self.send(Method::GET, &name, None).await?;
        if !get.status().is_success() {
            return Err(failure("reading", get).await);
        }
        match get.bytes().await {
            Ok(body) if body == probe => Ok(()),
            _ => Err("S3 storage: what was written did not read back the same".into()),
        }
    }

    /// Signs and sends a request for the object `name` (already prefixed).
    async fn send(
        &self,
        method: Method,
        name: &str,
        body: Option<Bytes>,
    ) -> std::result::Result<Response, String> {
        let path = format!("{}/{}", self.base, encode(name));
        let payload = match &body {
            Some(data) => hex::encode(Sha256::digest(data)),
            None => EMPTY_SHA256.to_owned(),
        };
        let date = DateTime::<Utc>::from(SystemTime::now())
            .format("%Y%m%dT%H%M%SZ")
            .to_string();
        let headers = [
            ("host", self.host.as_str()),
            ("x-amz-content-sha256", payload.as_str()),
            ("x-amz-date", date.as_str()),
        ];
        let auth = authorization(&Signing {
            method: method.as_str(),
            path: &path,
            headers: &headers,
            payload: &payload,
            access_key: &self.access_key,
            secret_key: &self.secret_key,
            region: &self.region,
            date: &date,
        });
        let mut req = self
            .client
            .request(method, format!("{}{path}", self.origin))
            .header("authorization", auth)
            .header("x-amz-content-sha256", &payload)
            .header("x-amz-date", &date);
        if let Some(data) = body {
            req = req
                .header("content-type", "application/octet-stream")
                .body(data);
        }
        req.send()
            .await
            .map_err(|e| format!("S3 storage unreachable: {e}"))
    }

    async fn ok(&self, method: Method, id: Uuid, body: Option<Bytes>) -> Result<Response> {
        let name = format!("{}{id}", self.prefix);
        let what = method.clone();
        let response = self.send(method, &name, body).await.map_err(|e| {
            eprintln!("{e}");
            DOWN
        })?;
        if !response.status().is_success() {
            eprintln!("{}", failure(what.as_str(), response).await);
            return Err(DOWN);
        }
        Ok(response)
    }

    /// Each upload has a fresh random ID: nothing is ever overwritten, so no
    /// conditional write (which not every S3-compatible storage offers).
    pub async fn create(&self, id: Uuid, data: Bytes) -> Result<()> {
        self.ok(Method::PUT, id, Some(data)).await.map(|_| ())
    }

    pub async fn len(&self, id: Uuid) -> Result<u64> {
        let head = self.ok(Method::HEAD, id, None).await?;
        head.headers()
            .get("content-length")
            .and_then(|h| h.to_str().ok()?.parse().ok())
            .ok_or(DOWN)
    }

    pub async fn read(&self, id: Uuid, size: usize) -> Result<Vec<u8>> {
        let mut response = self.ok(Method::GET, id, None).await?;
        let mut buf = Vec::with_capacity(size);
        while let Some(chunk) = response.chunk().await.map_err(|_| DOWN)? {
            if chunk.len() > size - buf.len() {
                return Err(DOWN);
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(buf)
    }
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

/// `s3.eu-west-1.amazonaws.com`, `s3-eu-west-1.amazonaws.com`.
fn infer_region(host: &str) -> Option<String> {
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

struct Signing<'a> {
    method: &'a str,
    /// Already encoded.
    path: &'a str,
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

fn authorization(s: &Signing) -> String {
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
        "{}\n{path}\n\n{canonical_headers}\n{signed}\n{}",
        s.method, s.payload
    );
    let day = &s.date[..8];
    let scope = format!("{day}/{}/s3/aws4_request", s.region);
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{scope}\n{}",
        s.date,
        hex::encode(Sha256::digest(canonical.as_bytes()))
    );
    let mut key = mac(format!("AWS4{}", s.secret_key).as_bytes(), day.as_bytes());
    for part in [s.region, "s3", "aws4_request"] {
        key = mac(&key, part.as_bytes());
    }
    let signature = hex::encode(mac(&key, to_sign.as_bytes()));
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope},SignedHeaders={signed},Signature={signature}",
        s.access_key
    )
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

    fn config(endpoint: &str, bucket: &str, path_style: bool) -> Config {
        Config {
            endpoint: endpoint.into(),
            bucket: bucket.into(),
            region: String::new(),
            prefix: "atomd/".into(),
            access_key: "id".into(),
            secret_key: "secret".into(),
            path_style,
        }
    }

    #[test]
    fn addresses() {
        let aws = S3::new(config("https://s3.eu-west-1.amazonaws.com", "notes", false)).unwrap();
        assert_eq!(
            (aws.origin.as_str(), aws.base.as_str()),
            ("https://notes.s3.eu-west-1.amazonaws.com", "")
        );
        assert_eq!(
            (aws.region.as_str(), aws.prefix.as_str()),
            ("eu-west-1", "atomd/")
        );
        let minio = S3::new(config("http://minio:9000", "notes", false)).unwrap();
        assert_eq!(
            (minio.origin.as_str(), minio.base.as_str()),
            ("http://minio:9000", "/notes")
        );
        assert_eq!(minio.host, "minio:9000");
        let ip = S3::new(config("http://192.168.1.5:9000/", "notes", false)).unwrap();
        assert_eq!(ip.base, "/notes");
        let r2 = S3::new(config(
            "https://acct.r2.cloudflarestorage.com",
            "notes",
            true,
        ))
        .unwrap();
        assert_eq!(
            (r2.origin.as_str(), r2.base.as_str()),
            ("https://acct.r2.cloudflarestorage.com", "/notes")
        );
        assert_eq!(r2.region, "us-east-1");
        let own = S3::new(config("https://notes.example.com", "notes", false)).unwrap();
        assert_eq!(own.host, "notes.example.com");
        for bad in [
            config("ftp://x", "notes", false),
            config("https://x.com", "", false),
            config("https://x.com", "a/b", false),
        ] {
            assert!(S3::new(bad).is_err());
        }
        let mut prefix = config("https://x.com", "notes", false);
        prefix.prefix = "a/../b".into();
        assert!(S3::new(prefix).is_err());
        assert_eq!(encode("a b/c$"), "a%20b/c%24");
    }
}
