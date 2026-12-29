//! Immutable ciphertext only. Physical addresses are assigned by the
//! database; neither the logical key nor a client-provided path reaches
//! the backend.
//!
//! Devices move the bytes themselves, through a short-lived URL per
//! object: presigned for the bucket (S3), or `/v1/blobs/{token}` on this
//! server (disk), the token an HMAC over the upload, the method, the
//! length and the deadline. Either way the URL is the whole capability:
//! no session goes with it.
use crate::Result;
use axum::{body::Bytes, http::StatusCode};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::{
    fs::File,
    io::{Read, Write},
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

mod s3;
#[cfg(test)]
pub(crate) use s3::presigned_valid;
pub(crate) use s3::{Config as S3Config, NoOverwrite};

#[derive(Clone)]
pub(super) enum Storage {
    /// Files in a folder of this machine (`ATOMD_DATA`).
    Disk(Arc<Disk>),
    /// An S3-compatible bucket (`ATOMD_S3_*`).
    S3(Arc<s3::S3>),
}

/// What is stored for an upload.
#[derive(Debug, PartialEq)]
pub(super) struct Landed {
    pub size: u64,
    /// The version a versioned bucket keeps these bytes as: a download
    /// URL names it, so nothing written over the name later is served.
    pub version: Option<String>,
}

/// What a device sends an object's bytes to: the method is PUT.
pub(super) struct Upload {
    pub url: String,
    /// Exactly these, signed into the URL: the length, no overwrite.
    pub headers: Vec<(String, String)>,
}

impl Storage {
    /// The folder `root`. Its tokens are signed with a key of this
    /// process: a URL handed out before a restart stops working, and the
    /// device asks for another.
    pub fn disk(root: PathBuf) -> Self {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).expect("system randomness");
        Self::Disk(Arc::new(Disk { root, key }))
    }
    /// The bucket `cfg` names, checked by writing and reading it back.
    pub async fn s3(cfg: S3Config) -> std::result::Result<Self, String> {
        let s3 = s3::S3::new(cfg)?;
        s3.check().await?;
        Ok(Self::S3(Arc::new(s3)))
    }
    /// Without the check: tests whose mock is not up yet.
    #[cfg(test)]
    pub fn s3_unchecked(cfg: S3Config) -> Self {
        Self::S3(Arc::new(s3::S3::new(cfg).unwrap()))
    }

    /// Where to PUT the upload `id` of `size` bytes, until `until`.
    pub fn upload(&self, id: Uuid, size: u64, until: SystemTime) -> Upload {
        match self {
            Self::Disk(disk) => Upload {
                url: disk.url(Token {
                    id,
                    write: true,
                    size,
                    until: ms(until),
                }),
                headers: vec![("content-length".into(), size.to_string())],
            },
            Self::S3(s3) => {
                let (now, seconds) = window(until);
                let (url, headers) = s3.upload(id, size, now, seconds);
                Upload { url, headers }
            }
        }
    }
    /// Where to GET the upload `id` of `size` bytes, until `until`: its
    /// `version`, when the bucket keeps versions.
    pub fn download(
        &self,
        id: Uuid,
        size: u64,
        version: Option<&str>,
        until: SystemTime,
    ) -> String {
        match self {
            Self::Disk(disk) => disk.url(Token {
                id,
                write: false,
                size,
                until: ms(until),
            }),
            Self::S3(s3) => {
                let (now, seconds) = window(until);
                s3.download(id, version, now, seconds)
            }
        }
    }

    /// What is stored as the upload `id`; `None`: nothing there (yet).
    pub async fn landed(&self, id: Uuid) -> Result<Option<Landed>> {
        match self {
            Self::Disk(disk) => {
                let path = disk.path(id);
                match tokio::task::spawn_blocking(move || path.metadata())
                    .await
                    .map_err(|_| DOWN)?
                {
                    Ok(meta) => Ok(Some(Landed {
                        size: meta.len(),
                        version: None,
                    })),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                    Err(_) => Err(DOWN),
                }
            }
            Self::S3(s3) => s3.landed(id).await,
        }
    }

    /// Removes the bytes of the uploads `ids`, a few at once: those that
    /// could not be removed. Gone already is fine.
    pub async fn remove(&self, ids: &[Uuid]) -> Vec<Uuid> {
        let mut failed = Vec::new();
        for chunk in ids.chunks(REMOVE) {
            let mut set = tokio::task::JoinSet::new();
            for &id in chunk {
                let storage = self.clone();
                set.spawn(async move { (id, storage.remove_one(id).await) });
            }
            let mut left: Vec<Uuid> = chunk.to_vec();
            while let Some(joined) = set.join_next().await {
                if let Ok((id, Ok(()))) = joined {
                    left.retain(|other| *other != id);
                }
            }
            failed.append(&mut left);
        }
        failed
    }

    async fn remove_one(&self, id: Uuid) -> Result<()> {
        match self {
            Self::Disk(disk) => {
                let path = disk.path(id);
                match tokio::task::spawn_blocking(move || std::fs::remove_file(path)).await {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    _ => Err(DOWN),
                }
            }
            Self::S3(s3) => s3.remove(id).await,
        }
    }

    /// Disk: partial uploads a crash left, older than `age`.
    pub async fn sweep_partial(&self, age: Duration) {
        let Self::Disk(disk) = self else {
            return;
        };
        let root = disk.root.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let now = SystemTime::now();
            for entry in std::fs::read_dir(&root)?.flatten() {
                let name = entry.file_name();
                let old = entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .is_ok_and(|t| now.duration_since(t).unwrap_or_default() > age);
                if old && name.to_string_lossy().ends_with(PART) {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
            std::io::Result::Ok(())
        })
        .await;
    }
}

/// The signing time, `now` to the whole second (as a presigned URL
/// carries it), and the whole seconds from there to `until` or just past
/// it (at least one): a URL never runs out before `until`.
fn window(until: SystemTime) -> (SystemTime, u64) {
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let now = UNIX_EPOCH + Duration::from_secs(since.as_secs());
    let left = until.duration_since(now).unwrap_or_default();
    (now, left.as_secs_f64().ceil().max(1.0) as u64)
}

pub(super) fn ms(at: SystemTime) -> i64 {
    at.duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

/// Uploads removed at once.
const REMOVE: usize = 8;
const DOWN: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
/// A partial upload's file name ends so.
const PART: &str = ".part";

pub(super) struct Disk {
    root: PathBuf,
    /// Signs the blob tokens.
    key: [u8; 32],
}

/// What a blob URL lets its holder do, until when.
#[derive(Debug, PartialEq)]
pub(super) struct Token {
    pub id: Uuid,
    /// PUT, else GET (and HEAD).
    pub write: bool,
    pub size: u64,
    /// Unix milliseconds.
    pub until: i64,
}

const TOKEN_VERSION: u8 = 1;
/// Version, upload, method, size, deadline.
const SIGNED: usize = 1 + 16 + 1 + 8 + 8;

impl Disk {
    pub fn path(&self, id: Uuid) -> PathBuf {
        self.root.join(id.to_string())
    }

    fn mac(&self) -> Hmac<Sha256> {
        Hmac::<Sha256>::new_from_slice(&self.key).expect("HMAC accepts any key length")
    }

    /// `/v1/blobs/{token}`: on this server, whatever address the device
    /// reaches it by.
    fn url(&self, token: Token) -> String {
        let mut data = Vec::with_capacity(SIGNED + 32);
        data.push(TOKEN_VERSION);
        data.extend_from_slice(token.id.as_bytes());
        data.push(token.write as u8);
        data.extend_from_slice(&token.size.to_be_bytes());
        data.extend_from_slice(&token.until.to_be_bytes());
        let mut mac = self.mac();
        mac.update(&data);
        data.extend_from_slice(&mac.finalize().into_bytes());
        format!("/v1/blobs/{}", URL_SAFE_NO_PAD.encode(data))
    }

    /// The token `text` if this server signed it; whether it is still
    /// valid is the caller's to check.
    pub fn token(&self, text: &str) -> Option<Token> {
        let data = URL_SAFE_NO_PAD.decode(text).ok()?;
        if data.len() != SIGNED + 32 || data[0] != TOKEN_VERSION {
            return None;
        }
        let mut mac = self.mac();
        mac.update(&data[..SIGNED]);
        mac.verify_slice(&data[SIGNED..]).ok()?;
        let write = match data[17] {
            0 => false,
            1 => true,
            _ => return None,
        };
        Some(Token {
            id: Uuid::from_slice(&data[1..17]).ok()?,
            write,
            size: u64::from_be_bytes(data[18..26].try_into().ok()?),
            until: i64::from_be_bytes(data[26..34].try_into().ok()?),
        })
    }

    /// Keeps `bytes` as the upload `id`, unless something is there
    /// already (`Ok(false)`): written aside, synced, then linked into
    /// place, so a crash never leaves a part where a whole one goes.
    pub async fn write(&self, id: Uuid, bytes: Bytes) -> Result<bool> {
        let root = self.root.clone();
        let target = self.path(id);
        tokio::task::spawn_blocking(move || -> std::io::Result<bool> {
            let mut nonce = [0u8; 8];
            getrandom::fill(&mut nonce).map_err(std::io::Error::other)?;
            let part = root.join(format!("{id}.{}{PART}", hex::encode(nonce)));
            let written = File::create_new(&part).and_then(|mut out| {
                out.write_all(&bytes)?;
                out.sync_all()
            });
            let linked = written.and_then(|()| match std::fs::hard_link(&part, &target) {
                Ok(()) => File::open(&root)?.sync_all().map(|()| true),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
                Err(e) => Err(e),
            });
            let _ = std::fs::remove_file(&part);
            linked
        })
        .await
        .map_err(|_| DOWN)?
        .map_err(|_| DOWN)
    }

    /// The upload `id`, exactly `size` bytes; `None`: not there.
    pub async fn read(&self, id: Uuid, size: u64) -> Result<Option<Vec<u8>>> {
        let path = self.path(id);
        let data = tokio::task::spawn_blocking(move || -> std::io::Result<Option<Vec<u8>>> {
            let file = match File::open(path) {
                Ok(file) => file,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e),
            };
            let mut buf = Vec::with_capacity(size as usize);
            file.take(size + 1).read_to_end(&mut buf)?;
            Ok(Some(buf))
        })
        .await
        .map_err(|_| DOWN)?
        .map_err(|_| DOWN)?;
        match data {
            Some(data) if data.len() as u64 != size => Err(DOWN),
            data => Ok(data),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_tokens_are_signed_and_bound() {
        let Storage::Disk(disk) = Storage::disk("/nonexistent".into()) else {
            unreachable!()
        };
        let id = Uuid::from_u128(7);
        let until = UNIX_EPOCH + Duration::from_millis(1_700_000_000_123);
        let url = Storage::Disk(disk.clone()).upload(id, 300, until).url;
        let token = url.strip_prefix("/v1/blobs/").unwrap();
        assert_eq!(
            disk.token(token),
            Some(Token {
                id,
                write: true,
                size: 300,
                until: 1_700_000_000_123
            })
        );
        // Any byte changed, or another server's key: not a token.
        let mut data = URL_SAFE_NO_PAD.decode(token).unwrap();
        data[20] ^= 1;
        assert_eq!(disk.token(&URL_SAFE_NO_PAD.encode(&data)), None);
        let Storage::Disk(other) = Storage::disk("/nonexistent".into()) else {
            unreachable!()
        };
        assert_eq!(other.token(token), None);
        assert_eq!(disk.token("nope"), None);
    }
}
