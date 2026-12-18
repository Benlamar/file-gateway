//! Optional S3-compatible object storage (MinIO, AWS S3, ...) for page images.

use std::sync::Arc;

use anyhow::{Context, bail};
use futures::StreamExt;
use object_store::{
    ObjectStore, ObjectStoreExt, PutPayload, aws::AmazonS3Builder, path::Path as ObjPath,
};

use crate::config::S3Config;

#[derive(Clone)]
pub struct Storage {
    store: Arc<dyn ObjectStore>,
    prefix: String,
    pub bucket: String,
}

/// Letters, digits and - _ . / only, no "..", no leading or trailing "/".
pub fn clean_prefix(p: &str) -> anyhow::Result<String> {
    let p = p.trim().trim_matches('/');
    if p.is_empty() {
        bail!("object_prefix is required to store files");
    }
    if p.len() > 512
        || p.contains("..")
        || p.contains("//")
        || !p
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./".contains(c))
    {
        bail!("object_prefix may only contain letters, digits and - _ . / (no ..)");
    }
    Ok(p.to_string())
}

impl Storage {
    pub fn new(c: &S3Config) -> anyhow::Result<Self> {
        let store = AmazonS3Builder::new()
            .with_endpoint(&c.endpoint)
            .with_bucket_name(&c.bucket)
            .with_access_key_id(&c.access_key)
            .with_secret_access_key(&c.secret_key)
            .with_region(&c.region)
            .with_allow_http(c.endpoint.starts_with("http://"))
            .with_virtual_hosted_style_request(false)
            .build()
            .context("S3 storage settings")?;
        Ok(Self {
            store: Arc::new(store),
            prefix: c.prefix.clone(),
            bucket: c.bucket.clone(),
        })
    }

    fn full_key(&self, key: &str) -> String {
        if self.prefix.is_empty() {
            key.to_string()
        } else {
            format!("{}/{key}", self.prefix)
        }
    }

    /// Writes one object; returns the key as stored in the bucket.
    pub async fn put(&self, key: &str, data: Vec<u8>) -> anyhow::Result<String> {
        let full = self.full_key(key);
        self.store
            .put(&ObjPath::from(full.as_str()), PutPayload::from(data))
            .await
            .with_context(|| format!("store {full}"))?;
        Ok(full)
    }

    /// Reachability check: list at most one object.
    pub async fn ping(&self) -> anyhow::Result<()> {
        let prefix = if self.prefix.is_empty() {
            None
        } else {
            Some(ObjPath::from(self.prefix.as_str()))
        };
        let mut list = self.store.list(prefix.as_ref());
        if let Some(r) = list.next().await {
            r.context("list bucket")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::clean_prefix;

    #[test]
    fn prefixes() {
        assert_eq!(
            clean_prefix("/sessions/abc-1/pages/").unwrap(),
            "sessions/abc-1/pages"
        );
        for bad in ["", "../etc", "a/../b", "a//b", "a b", "a\\b", "ok?x"] {
            assert!(clean_prefix(bad).is_err(), "{bad:?} accepted");
        }
    }
}
