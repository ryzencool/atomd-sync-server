//! Dino ID access tokens: RS256 JWTs whose `aud` names this service
//! (RFC 8707 resource, RFC 9068 shape). One is spent on one exchange for a
//! device session; the service never accepts them on other routes.
use crate::Result;
use axum::http::{HeaderMap, StatusCode as S};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::HashMap,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::RwLock;

const MAX_TOKEN: usize = 8192;
const SKEW: u64 = 30;
// An unknown `kid` may mean the issuer rotated keys; refetch at most this often.
const REFETCH: Duration = Duration::from_secs(60);

pub(super) struct Issuer {
    issuer: String,
    audience: String,
    client: String,
    http: reqwest::Client,
    keys: RwLock<Keys>,
}

#[derive(Default)]
struct Keys {
    by_id: HashMap<String, RsaPublicKeyComponents<Vec<u8>>>,
    fetched: Option<Instant>,
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    kid: String,
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    aud: Value,
    exp: u64,
    #[serde(default)]
    nbf: Option<u64>,
    #[serde(default)]
    iat: Option<u64>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    azp: Option<String>,
}

/// Only the subject leaves verification; email and phone never reach this service.
pub(super) struct Verified {
    pub subject: String,
    /// When Dino ID issued the token, in seconds since 1970.
    pub issued: Option<u64>,
}

impl Issuer {
    pub fn new(
        issuer: String,
        audience: String,
        client: String,
    ) -> std::result::Result<Self, &'static str> {
        const BAD: &str = "invalid Dino ID issuer configuration";
        let local =
            issuer.starts_with("http://127.0.0.1:") || issuer.starts_with("http://localhost:");
        if !(issuer.starts_with("https://") || local)
            || issuer.ends_with('/')
            || audience.is_empty()
            || client.is_empty()
        {
            return Err(BAD);
        }
        let http = crate::http_client()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| BAD)?;
        Ok(Self {
            issuer,
            audience,
            client,
            http,
            keys: RwLock::default(),
        })
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub async fn verify(&self, headers: &HeaderMap) -> Result<Verified> {
        let token = bearer(headers)?;
        let mut parts = token.split('.');
        let (Some(head), Some(body), Some(sig), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(S::UNAUTHORIZED);
        };
        let header: Header = decode_json(head)?;
        if header.alg != "RS256" {
            return Err(S::UNAUTHORIZED);
        }
        let signature = URL_SAFE_NO_PAD.decode(sig).map_err(|_| S::UNAUTHORIZED)?;
        let signed = &token.as_bytes()[..head.len() + 1 + body.len()];
        self.check_signature(&header.kid, signed, &signature)
            .await?;
        let claims: Claims = decode_json(body)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| S::SERVICE_UNAVAILABLE)?
            .as_secs();
        let audience_ok = match &claims.aud {
            Value::String(a) => *a == self.audience,
            Value::Array(list) => list.iter().any(|a| a.as_str() == Some(&self.audience)),
            _ => false,
        };
        let client = claims.client_id.as_deref().or(claims.azp.as_deref());
        if claims.iss != self.issuer
            || !audience_ok
            || client != Some(self.client.as_str())
            || claims.exp + SKEW <= now
            || claims.nbf.is_some_and(|t| t > now + SKEW)
            || claims.iat.is_some_and(|t| t > now + SKEW)
            || claims.sub.is_empty()
            || claims.sub.len() > 255
        {
            return Err(S::UNAUTHORIZED);
        }
        Ok(Verified {
            subject: claims.sub,
            issued: claims.iat,
        })
    }

    async fn check_signature(&self, kid: &str, signed: &[u8], signature: &[u8]) -> Result<()> {
        {
            let keys = self.keys.read().await;
            if let Some(key) = keys.by_id.get(kid) {
                return key
                    .verify(&RSA_PKCS1_2048_8192_SHA256, signed, signature)
                    .map_err(|_| S::UNAUTHORIZED);
            }
        }
        let mut keys = self.keys.write().await;
        if !keys.by_id.contains_key(kid) && keys.fetched.is_none_or(|t| t.elapsed() >= REFETCH) {
            keys.by_id = self.fetch_keys().await?;
            keys.fetched = Some(Instant::now());
        }
        keys.by_id
            .get(kid)
            .ok_or(S::UNAUTHORIZED)?
            .verify(&RSA_PKCS1_2048_8192_SHA256, signed, signature)
            .map_err(|_| S::UNAUTHORIZED)
    }

    // Discovery names the key set; its issuer must be the one configured.
    async fn fetch_keys(&self) -> Result<HashMap<String, RsaPublicKeyComponents<Vec<u8>>>> {
        let meta = self
            .get(&format!("{}/.well-known/openid-configuration", self.issuer))
            .await?;
        if meta["issuer"].as_str() != Some(self.issuer.as_str()) {
            return Err(S::SERVICE_UNAVAILABLE);
        }
        let url = meta["jwks_uri"].as_str().ok_or(S::SERVICE_UNAVAILABLE)?;
        if !url.starts_with(&self.issuer) {
            return Err(S::SERVICE_UNAVAILABLE);
        }
        let set = self.get(url).await?;
        let mut out = HashMap::new();
        for key in set["keys"].as_array().ok_or(S::SERVICE_UNAVAILABLE)? {
            if key["kty"] != "RSA" || key.get("use").is_some_and(|u| u != "sig") {
                continue;
            }
            let (Some(kid), Some(n), Some(e)) =
                (key["kid"].as_str(), key["n"].as_str(), key["e"].as_str())
            else {
                continue;
            };
            let (Ok(n), Ok(e)) = (URL_SAFE_NO_PAD.decode(n), URL_SAFE_NO_PAD.decode(e)) else {
                continue;
            };
            out.insert(kid.to_owned(), RsaPublicKeyComponents { n, e });
        }
        Ok(out)
    }

    async fn get(&self, url: &str) -> Result<Value> {
        let resp = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|_| S::SERVICE_UNAVAILABLE)?;
        if !resp.status().is_success() {
            return Err(S::SERVICE_UNAVAILABLE);
        }
        let bytes = resp.bytes().await.map_err(|_| S::SERVICE_UNAVAILABLE)?;
        if bytes.len() > 65536 {
            return Err(S::SERVICE_UNAVAILABLE);
        }
        serde_json::from_slice(&bytes).map_err(|_| S::SERVICE_UNAVAILABLE)
    }
}

fn bearer(headers: &HeaderMap) -> Result<&str> {
    let mut values = headers.get_all("authorization").iter();
    let token = values
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .ok_or(S::UNAUTHORIZED)?;
    if values.next().is_some()
        || token.is_empty()
        || token.len() > MAX_TOKEN
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(S::UNAUTHORIZED);
    }
    Ok(token)
}

fn decode_json<T: for<'de> Deserialize<'de>>(part: &str) -> Result<T> {
    let bytes = URL_SAFE_NO_PAD.decode(part).map_err(|_| S::UNAUTHORIZED)?;
    serde_json::from_slice(&bytes).map_err(|_| S::UNAUTHORIZED)
}
