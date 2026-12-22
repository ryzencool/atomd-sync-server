//! Immutable ciphertext only. Physical addresses are assigned by PostgreSQL;
//! neither the logical key nor a client-provided path reaches the backend.
use crate::Result;
use axum::{body::Bytes, http::StatusCode};
use std::{
    fs::File,
    io::{Read, Write},
    path::PathBuf,
};
use uuid::Uuid;

mod s3;
pub(crate) use s3::Config as S3Config;

#[derive(Clone)]
pub(super) enum Storage {
    /// Files in a folder of this machine (`ATOMD_DATA`).
    Disk(PathBuf),
    /// An S3-compatible bucket (`ATOMD_S3_*`).
    S3(s3::S3),
}
impl Storage {
    /// The bucket `cfg` names, checked by writing and reading it back.
    pub async fn s3(cfg: S3Config) -> std::result::Result<Self, String> {
        let s3 = s3::S3::new(cfg)?;
        s3.check().await?;
        Ok(Self::S3(s3))
    }
    /// Without the check: tests whose mock answers only uploads' requests.
    #[cfg(test)]
    pub fn s3_unchecked(cfg: S3Config) -> Self {
        Self::S3(s3::S3::new(cfg).unwrap())
    }
    pub async fn create(&self, id: Uuid, bytes: Bytes) -> Result<()> {
        let size = bytes.len() as u64;
        match self {
            Self::Disk(root) => {
                let root = root.clone();
                tokio::task::spawn_blocking(move || -> std::io::Result<()> {
                    let path = root.join(id.to_string());
                    let mut out = File::create_new(&path)?;
                    if let Err(e) = out
                        .write_all(&bytes)
                        .and_then(|_| out.sync_all())
                        .and_then(|_| File::open(root)?.sync_all())
                    {
                        let _ = std::fs::remove_file(&path);
                        return Err(e);
                    }
                    Ok(())
                })
                .await
                .map_err(|_| DOWN)?
                .map_err(|_| DOWN)?;
            }
            Self::S3(s3) => s3.create(id, bytes).await?,
        }
        self.verify(id, size).await
    }
    pub async fn verify(&self, id: Uuid, size: u64) -> Result<()> {
        let actual = match self {
            Self::Disk(root) => {
                let path = root.join(id.to_string());
                tokio::task::spawn_blocking(move || path.metadata())
                    .await
                    .map_err(|_| DOWN)?
                    .map_err(|_| DOWN)?
                    .len()
            }
            Self::S3(s3) => s3.len(id).await?,
        };
        if size != actual {
            return Err(DOWN);
        }
        Ok(())
    }
    pub async fn read(&self, id: Uuid, size: usize) -> Result<Vec<u8>> {
        let data = match self {
            Self::Disk(root) => {
                let path = root.join(id.to_string());
                tokio::task::spawn_blocking(move || -> std::io::Result<_> {
                    let mut buf = Vec::with_capacity(size);
                    File::open(path)?
                        .take(size as u64 + 1)
                        .read_to_end(&mut buf)?;
                    Ok(buf)
                })
                .await
                .map_err(|_| DOWN)?
                .map_err(|_| DOWN)?
            }
            Self::S3(s3) => s3.read(id, size).await?,
        };
        if data.len() != size {
            return Err(DOWN);
        }
        Ok(data)
    }
}

const DOWN: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
