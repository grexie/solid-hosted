//! Amazon S3 repository for portable `.solid` bundles and target-specific JIT-precompiled
//! `.csolid` (`.cwasm`) cache slices, paired with a bounded local LRU cache.

use anyhow::{Context, Result};
use async_trait::async_trait;
use aws_sdk_s3::primitives::ByteStream;
use aws_sdk_s3::types::{Delete, ObjectIdentifier};
use aws_sdk_s3::Client as S3Client;
use bytes::Bytes;
use lru::LruCache;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, RwLock};

/// Canonical S3 key layout for `.solid` bundles, expanded release files, and precompiled `.cwasm` cache.
pub const MAX_RELEASE_VFS_FILES: usize = 2_048;

fn validate_key_component(label: &str, s: &str) -> Result<()> {
    if s.is_empty()
        || s == "."
        || s == ".."
        || s.contains('/')
        || s.contains('\\')
        || s.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        anyhow::bail!("invalid {label} for release S3 key");
    }
    Ok(())
}

/// Validates a relative release S3 path (`SOLID-004`): rejects empty paths, leading/trailing `/`,
/// empty segments (`//`), `.` / `..` traversal segments, `\`, NUL, and ASCII control characters.
pub fn validate_release_rel_path(rel_path: &str) -> Result<String> {
    if rel_path.is_empty()
        || rel_path.starts_with('/')
        || rel_path.ends_with('/')
        || rel_path.contains('\\')
        || rel_path.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        anyhow::bail!("invalid release relative path: '{rel_path}'");
    }
    for seg in rel_path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            anyhow::bail!("path traversal or empty segment in release path: '{rel_path}'");
        }
    }
    Ok(rel_path.to_string())
}

pub fn solid_key(tenant_id: &str, sha256: &str) -> String {
    format!("tenants/{tenant_id}/releases/{sha256}.solid")
}

pub fn release_dir_prefix(tenant_id: &str, sha256: &str) -> String {
    format!("tenants/{tenant_id}/releases/{sha256}/")
}

pub fn try_release_object_key(tenant_id: &str, sha256: &str, rel_path: &str) -> Result<String> {
    validate_key_component("tenant_id", tenant_id)?;
    validate_key_component("sha256", sha256)?;
    let clean = validate_release_rel_path(rel_path)?;
    Ok(format!("tenants/{tenant_id}/releases/{sha256}/{clean}"))
}

pub fn release_object_key(tenant_id: &str, sha256: &str, rel_path: &str) -> String {
    try_release_object_key(tenant_id, sha256, rel_path)
        .expect("release_object_key called with unsafe path")
}

pub fn csolid_key(target_triple: &str, wasmtime_tag: &str, sha256: &str) -> String {
    format!("cache/cwasm/{target_triple}/{wasmtime_tag}/{sha256}.cwasm")
}

pub fn current_target_triple() -> String {
    format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS)
}

fn is_s3_not_found(
    err: &aws_sdk_s3::error::SdkError<aws_sdk_s3::operation::get_object::GetObjectError>,
) -> bool {
    if let Some(se) = err.as_service_error() {
        if se.is_no_such_key() {
            return true;
        }
    }
    let dbg = format!("{err:?}");
    dbg.contains("NoSuchKey") || dbg.contains("404") || dbg.contains("NotFound")
}

/// Abstract repository storing `.solid` bundles and precompiled `.csolid` JIT slices.
#[async_trait]
pub trait ArtifactRepository: Send + Sync + 'static {
    async fn put_solid(&self, tenant_id: &str, data: Bytes) -> Result<String>;
    async fn get_solid(&self, tenant_id: &str, sha256: &str) -> Result<Option<Bytes>>;

    async fn put_csolid(
        &self,
        target_triple: &str,
        wasmtime_tag: &str,
        sha256: &str,
        data: Bytes,
    ) -> Result<()>;

    async fn get_csolid(
        &self,
        target_triple: &str,
        wasmtime_tag: &str,
        sha256: &str,
    ) -> Result<Option<Bytes>>;

    /// Stores a file inside an expanded release directory (`tenants/<id>/releases/<sha>/<rel_path>`).
    async fn put_release_object(
        &self,
        tenant_id: &str,
        sha256: &str,
        rel_path: &str,
        data: Bytes,
    ) -> Result<()>;

    /// Reads a file from an expanded release directory (`tenants/<id>/releases/<sha>/<rel_path>`).
    async fn get_release_object(
        &self,
        tenant_id: &str,
        sha256: &str,
        rel_path: &str,
    ) -> Result<Option<Bytes>>;

    /// Lists & reads all files under a sub-prefix of an expanded release directory
    /// (used by in-memory test backends; production mounts S3 directly via `s3_client_and_bucket`).
    async fn list_release_objects(
        &self,
        tenant_id: &str,
        sha256: &str,
        sub_prefix: &str,
    ) -> Result<Vec<(String, Bytes)>>;

    /// Deletes an entire expanded release directory (`tenants/<id>/releases/<sha>/`)
    /// plus any legacy `tenants/<id>/releases/<sha>.solid` file. Returns number of deleted objects.
    async fn delete_release_dir(&self, tenant_id: &str, sha256: &str) -> Result<usize>;

    /// Exposes the underlying AWS S3 client and bucket name so the daemon can mount expanded
    /// release VFS prefixes directly from S3 using its IAM Task Role.
    fn s3_client_and_bucket(&self) -> Option<(S3Client, String)> {
        None
    }
}

/// Production Amazon S3 implementation with local in-memory LRU cache for `.csolid` hot path.
#[derive(Clone)]
pub struct S3ArtifactRepo {
    client: S3Client,
    bucket: String,
    solid_lru: Arc<Mutex<LruCache<String, Bytes>>>,
    csolid_lru: Arc<Mutex<LruCache<String, Bytes>>>,
}

impl S3ArtifactRepo {
    pub fn new(client: S3Client, bucket: impl Into<String>, lru_capacity: usize) -> Self {
        let cap = NonZeroUsize::new(lru_capacity.max(16)).unwrap();
        Self {
            client,
            bucket: bucket.into(),
            solid_lru: Arc::new(Mutex::new(LruCache::new(cap))),
            csolid_lru: Arc::new(Mutex::new(LruCache::new(cap))),
        }
    }
}

#[async_trait]
impl ArtifactRepository for S3ArtifactRepo {
    async fn put_solid(&self, tenant_id: &str, data: Bytes) -> Result<String> {
        let sha256 = hex::encode(Sha256::digest(&data));
        let key = solid_key(tenant_id, &sha256);
        self.client
            .put_object()
            .bucket(&self.bucket)
            .key(&key)
            .content_type("application/octet-stream")
            .body(ByteStream::from(data.clone()))
            .send()
            .await
            .with_context(|| format!("s3 put_object failed for s3://{}/{key}", self.bucket))?;
        self.solid_lru.lock().unwrap().put(key, data);
        Ok(sha256)
    }

    async fn get_solid(&self, tenant_id: &str, sha256: &str) -> Result<Option<Bytes>> {
        let key = solid_key(tenant_id, sha256);
        if let Some(hit) = self.solid_lru.lock().unwrap().get(&key).cloned() {
            return Ok(Some(hit));
        }
        match self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(&key)
            .send()
            .await
        {
            Ok(out) => {
                let bytes = out.body.collect().await?.into_bytes();
                self.solid_lru.lock().unwrap().put(key, bytes.clone());
                Ok(Some(bytes))
            }
            Err(err) => {
                if is_s3_not_found(&err) {
                    Ok(None)
                } else {
                    Err(err).with_context(|| format!("s3 get_object failed for {key}"))
                }
            }
        }
    }

    async fn put_csolid(
        &self,
        target_triple: &str,
        wasmtime_tag: &str,
        sha256: &str,
        data: Bytes,
    ) -> Result<()> {
        let key = csolid_key(target_triple, wasmtime_tag, sha256);
        self.client
            .put_object()
            .bucket(&self.bucket)
            .key(&key)
            .content_type("application/octet-stream")
            .body(ByteStream::from(data.clone()))
            .send()
            .await
            .with_context(|| format!("s3 put_object failed for s3://{}/{key}", self.bucket))?;
        self.csolid_lru.lock().unwrap().put(key, data);
        Ok(())
    }

    async fn get_csolid(
        &self,
        target_triple: &str,
        wasmtime_tag: &str,
        sha256: &str,
    ) -> Result<Option<Bytes>> {
        let key = csolid_key(target_triple, wasmtime_tag, sha256);
        if let Some(hit) = self.csolid_lru.lock().unwrap().get(&key).cloned() {
            return Ok(Some(hit));
        }
        match self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(&key)
            .send()
            .await
        {
            Ok(out) => {
                let bytes = out.body.collect().await?.into_bytes();
                self.csolid_lru.lock().unwrap().put(key, bytes.clone());
                Ok(Some(bytes))
            }
            Err(err) => {
                if is_s3_not_found(&err) {
                    Ok(None)
                } else {
                    Err(err).with_context(|| format!("s3 get_object failed for {key}"))
                }
            }
        }
    }

    async fn put_release_object(
        &self,
        tenant_id: &str,
        sha256: &str,
        rel_path: &str,
        data: Bytes,
    ) -> Result<()> {
        let key = try_release_object_key(tenant_id, sha256, rel_path)?;
        self.client
            .put_object()
            .bucket(&self.bucket)
            .key(&key)
            .content_type("application/octet-stream")
            .body(ByteStream::from(data.clone()))
            .send()
            .await
            .with_context(|| format!("s3 put_object failed for s3://{}/{key}", self.bucket))?;
        if rel_path == "manifest.json" || rel_path == "entry.wasm" {
            self.solid_lru.lock().unwrap().put(key, data);
        }
        Ok(())
    }

    async fn get_release_object(
        &self,
        tenant_id: &str,
        sha256: &str,
        rel_path: &str,
    ) -> Result<Option<Bytes>> {
        let key = try_release_object_key(tenant_id, sha256, rel_path)?;
        if let Some(hit) = self.solid_lru.lock().unwrap().get(&key).cloned() {
            return Ok(Some(hit));
        }
        match self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(&key)
            .send()
            .await
        {
            Ok(out) => {
                let bytes = out.body.collect().await?.into_bytes();
                if rel_path == "manifest.json" || rel_path == "entry.wasm" {
                    self.solid_lru.lock().unwrap().put(key, bytes.clone());
                }
                Ok(Some(bytes))
            }
            Err(err) => {
                if is_s3_not_found(&err) {
                    Ok(None)
                } else {
                    Err(err).with_context(|| format!("s3 get_object failed for {key}"))
                }
            }
        }
    }

    async fn list_release_objects(
        &self,
        tenant_id: &str,
        sha256: &str,
        sub_prefix: &str,
    ) -> Result<Vec<(String, Bytes)>> {
        let base = try_release_object_key(tenant_id, sha256, sub_prefix)?;
        let prefix = if base.ends_with('/') {
            base
        } else {
            format!("{base}/")
        };
        let mut out_files = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut req = self
                .client
                .list_objects_v2()
                .bucket(&self.bucket)
                .prefix(&prefix);
            if let Some(t) = token.take() {
                req = req.continuation_token(t);
            }
            let page = req.send().await?;
            for obj in page.contents() {
                let Some(k) = obj.key() else { continue };
                let Some(rel) = k.strip_prefix(&prefix) else { continue };
                if rel.is_empty() || rel.ends_with('/') {
                    continue;
                }
                let _ = validate_release_rel_path(rel)?;
                if out_files.len() >= MAX_RELEASE_VFS_FILES {
                    anyhow::bail!(
                        "release VFS file count exceeds {MAX_RELEASE_VFS_FILES} maximum"
                    );
                }
                let got = self
                    .client
                    .get_object()
                    .bucket(&self.bucket)
                    .key(k)
                    .send()
                    .await?;
                let bytes = got.body.collect().await?.into_bytes();
                out_files.push((rel.to_string(), bytes));
            }
            if page.is_truncated() == Some(true) {
                token = page.next_continuation_token().map(|s| s.to_string());
            } else {
                break;
            }
        }
        Ok(out_files)
    }

    async fn delete_release_dir(&self, tenant_id: &str, sha256: &str) -> Result<usize> {
        let prefix = release_dir_prefix(tenant_id, sha256);
        let legacy_key = solid_key(tenant_id, sha256);
        let mut keys_to_delete: Vec<String> = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut req = self
                .client
                .list_objects_v2()
                .bucket(&self.bucket)
                .prefix(&prefix);
            if let Some(t) = token.take() {
                req = req.continuation_token(t);
            }
            let page = req.send().await?;
            for obj in page.contents() {
                if let Some(k) = obj.key() {
                    keys_to_delete.push(k.to_string());
                }
            }
            if page.is_truncated() == Some(true) {
                token = page.next_continuation_token().map(|s| s.to_string());
            } else {
                break;
            }
        }
        // Also remove any legacy `<sha256>.solid` key if it exists.
        keys_to_delete.push(legacy_key.clone());

        let mut deleted = 0usize;
        for chunk in keys_to_delete.chunks(1000) {
            let objs: Vec<ObjectIdentifier> = chunk
                .iter()
                .filter_map(|k| ObjectIdentifier::builder().key(k).build().ok())
                .collect();
            if objs.is_empty() {
                continue;
            }
            let del = Delete::builder()
                .set_objects(Some(objs))
                .quiet(true)
                .build()?;
            self.client
                .delete_objects()
                .bucket(&self.bucket)
                .delete(del)
                .send()
                .await
                .with_context(|| format!("s3 delete_objects failed for prefix {prefix}"))?;
            deleted += chunk.len();
        }

        // Evict deleted release keys from local LRU.
        {
            let mut lru = self.solid_lru.lock().unwrap();
            for k in &keys_to_delete {
                lru.pop(k);
            }
        }
        Ok(deleted)
    }

    fn s3_client_and_bucket(&self) -> Option<(S3Client, String)> {
        Some((self.client.clone(), self.bucket.clone()))
    }
}

/// In-memory `ArtifactRepository` for unit/integration tests and local development.
#[derive(Clone, Default)]
pub struct InMemoryArtifactRepo {
    objects: Arc<RwLock<HashMap<String, Bytes>>>,
}

impl InMemoryArtifactRepo {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl ArtifactRepository for InMemoryArtifactRepo {
    async fn put_solid(&self, tenant_id: &str, data: Bytes) -> Result<String> {
        let sha = hex::encode(Sha256::digest(&data));
        self.objects
            .write()
            .unwrap()
            .insert(solid_key(tenant_id, &sha), data);
        Ok(sha)
    }

    async fn get_solid(&self, tenant_id: &str, sha256: &str) -> Result<Option<Bytes>> {
        Ok(self
            .objects
            .read()
            .unwrap()
            .get(&solid_key(tenant_id, sha256))
            .cloned())
    }

    async fn put_csolid(
        &self,
        target_triple: &str,
        wasmtime_tag: &str,
        sha256: &str,
        data: Bytes,
    ) -> Result<()> {
        self.objects
            .write()
            .unwrap()
            .insert(csolid_key(target_triple, wasmtime_tag, sha256), data);
        Ok(())
    }

    async fn get_csolid(
        &self,
        target_triple: &str,
        wasmtime_tag: &str,
        sha256: &str,
    ) -> Result<Option<Bytes>> {
        Ok(self
            .objects
            .read()
            .unwrap()
            .get(&csolid_key(target_triple, wasmtime_tag, sha256))
            .cloned())
    }

    async fn put_release_object(
        &self,
        tenant_id: &str,
        sha256: &str,
        rel_path: &str,
        data: Bytes,
    ) -> Result<()> {
        let key = try_release_object_key(tenant_id, sha256, rel_path)?;
        self.objects.write().unwrap().insert(key, data);
        Ok(())
    }

    async fn get_release_object(
        &self,
        tenant_id: &str,
        sha256: &str,
        rel_path: &str,
    ) -> Result<Option<Bytes>> {
        let key = try_release_object_key(tenant_id, sha256, rel_path)?;
        Ok(self.objects.read().unwrap().get(&key).cloned())
    }

    async fn list_release_objects(
        &self,
        tenant_id: &str,
        sha256: &str,
        sub_prefix: &str,
    ) -> Result<Vec<(String, Bytes)>> {
        let base = try_release_object_key(tenant_id, sha256, sub_prefix)?;
        let prefix = if base.ends_with('/') {
            base
        } else {
            format!("{base}/")
        };
        let guard = self.objects.read().unwrap();
        let mut out = Vec::new();
        for (k, v) in guard.iter() {
            if let Some(rel) = k.strip_prefix(&prefix) {
                if validate_release_rel_path(rel).is_err() {
                    anyhow::bail!("unsafe VFS path in release: '{rel}'");
                }
                if out.len() >= MAX_RELEASE_VFS_FILES {
                    anyhow::bail!(
                        "release VFS file count exceeds {MAX_RELEASE_VFS_FILES} maximum"
                    );
                }
                out.push((rel.to_string(), v.clone()));
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    async fn delete_release_dir(&self, tenant_id: &str, sha256: &str) -> Result<usize> {
        let prefix = release_dir_prefix(tenant_id, sha256);
        let legacy = solid_key(tenant_id, sha256);
        let mut guard = self.objects.write().unwrap();
        let before = guard.len();
        guard.retain(|k, _| !k.starts_with(&prefix) && k != &legacy);
        Ok(before.saturating_sub(guard.len()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solid_004_release_rel_path_validation() {
        assert!(validate_release_rel_path("vfs/0/index.html").is_ok());
        assert!(validate_release_rel_path("manifest.json").is_ok());
        for bad in [
            "",
            "/leading",
            "trailing/",
            "vfs/0/../secret",
            "vfs/0/./file",
            "vfs\\0\\win",
            "vfs/0/\x00nul",
            "vfs/0/\nctrl",
            "vfs//double",
        ] {
            assert!(
                validate_release_rel_path(bad).is_err(),
                "path '{bad}' should fail validation"
            );
            assert!(try_release_object_key("t1", "abc", bad).is_err());
        }
        assert!(try_release_object_key("../escape", "abc", "manifest.json").is_err());
    }
}
