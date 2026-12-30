//! Hardened immutable static-site catalog backed by BLAKE3 `MerkleObject`s.
//!
//! Security invariants:
//! - Canonicalizes the operator-configured `root_dir` once, walks subdirectories
//!   with strict depth (`MAX_DIR_DEPTH`), file-count (`MAX_SITE_FILES`),
//!   per-file (`DEFAULT_MAX_FILE_BYTES` / `HARD_MAX_FILE_BYTES`), and aggregate
//!   size (`MAX_TOTAL_SITE_BYTES`) bounds.
//! - Uses `lstat` (`DirEntry::file_type`) and NEVER follows symlinks, skips
//!   special files (FIFOs/sockets/devices), and rejects any TOCTOU path escape
//!   outside `canonical_root`.
//! - Rejects dotfiles/dotdirs (`.git`, `.env`, `.htaccess`, etc.) and any path
//!   segment containing control bytes, spaces, backslashes, percent signs, or
//!   non-ASCII bytes.
//! - Normalizes untrusted HTTP request paths fail-closed (`normalize_http_path`),
//!   defeating `..`, `%2e`, `%2f`, `%5c`, `\\`, NUL, C0/C1/non-ASCII, fragment
//!   (`#`), and query-string smuggling.

use core::fmt;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use rnet_app::{
    AppError, MerkleChunkProof, MerkleManifest, MerkleObject, DEFAULT_CHUNK_SIZE, MAX_CHUNK_SIZE,
    MAX_OBJECT_LEN, MIN_CHUNK_SIZE,
};

/// Maximum subdirectory recursion depth permitted under the site root.
pub const MAX_DIR_DEPTH: usize = 16;
/// Maximum number of static files cataloged per site.
pub const MAX_SITE_FILES: usize = 1024;
/// Default maximum single static asset size (4 MiB).
pub const DEFAULT_MAX_FILE_BYTES: usize = 4 * 1024 * 1024;
/// Hard upper ceiling on single static asset size (matches `rnet_app::MAX_OBJECT_LEN`).
pub const HARD_MAX_FILE_BYTES: usize = MAX_OBJECT_LEN;
/// Maximum aggregate byte size of all static assets in a catalog (64 MiB).
pub const MAX_TOTAL_SITE_BYTES: usize = 64 * 1024 * 1024;
/// Maximum raw HTTP request-target path length accepted by `normalize_http_path`.
pub const MAX_HTTP_PATH_LEN: usize = 1024;
/// Default BLAKE3 Merkle chunk size (4 KiB).
pub const DEFAULT_SITE_CHUNK_SIZE: u32 = DEFAULT_CHUNK_SIZE;

/// Bounded configuration for loading a `StaticSiteCatalog`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SiteCatalogConfig {
    pub max_dir_depth: usize,
    pub max_files: usize,
    pub max_file_bytes: usize,
    pub max_total_bytes: usize,
    pub chunk_size: u32,
}

impl Default for SiteCatalogConfig {
    fn default() -> Self {
        Self {
            max_dir_depth: MAX_DIR_DEPTH,
            max_files: MAX_SITE_FILES,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_total_bytes: MAX_TOTAL_SITE_BYTES,
            chunk_size: DEFAULT_SITE_CHUNK_SIZE,
        }
    }
}

impl SiteCatalogConfig {
    /// Validate all catalog bounds fail-closed.
    pub fn validate(&self) -> Result<(), SiteFsError> {
        if self.max_dir_depth == 0 || self.max_dir_depth > MAX_DIR_DEPTH {
            return Err(SiteFsError::InvalidConfig("max_dir_depth out of bounds"));
        }
        if self.max_files == 0 || self.max_files > MAX_SITE_FILES {
            return Err(SiteFsError::InvalidConfig("max_files out of bounds"));
        }
        if self.max_file_bytes == 0 || self.max_file_bytes > HARD_MAX_FILE_BYTES {
            return Err(SiteFsError::InvalidConfig("max_file_bytes out of bounds"));
        }
        if self.max_total_bytes == 0
            || self.max_total_bytes < self.max_file_bytes
            || self.max_total_bytes > MAX_TOTAL_SITE_BYTES
        {
            return Err(SiteFsError::InvalidConfig("max_total_bytes out of bounds"));
        }
        if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&self.chunk_size) {
            return Err(SiteFsError::InvalidConfig("chunk_size out of bounds"));
        }
        Ok(())
    }
}

/// Errors returned by static-site catalog loading and path lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SiteFsError {
    InvalidConfig(&'static str),
    RootNotDirectory,
    IoError(String),
    LimitExceeded(&'static str),
    InvalidPath,
    NotFound,
    MerkleError(AppError),
}

impl fmt::Display for SiteFsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SiteFsError::InvalidConfig(msg) => write!(f, "invalid site catalog config: {msg}"),
            SiteFsError::RootNotDirectory => write!(f, "site root is not a directory"),
            SiteFsError::IoError(msg) => write!(f, "site filesystem I/O error: {msg}"),
            SiteFsError::LimitExceeded(msg) => write!(f, "site catalog limit exceeded: {msg}"),
            SiteFsError::InvalidPath => write!(f, "invalid request path"),
            SiteFsError::NotFound => write!(f, "asset not found"),
            SiteFsError::MerkleError(e) => write!(f, "merkle construction failed: {e}"),
        }
    }
}

impl std::error::Error for SiteFsError {}

impl From<AppError> for SiteFsError {
    fn from(e: AppError) -> Self {
        SiteFsError::MerkleError(e)
    }
}

/// Immutable, BLAKE3 Merkle-committed static site asset.
#[derive(Clone, Debug)]
pub struct SiteAsset {
    path: String,
    content_type: &'static str,
    etag: String,
    merkle: MerkleObject,
}

impl SiteAsset {
    /// Canonical URL path (e.g. `"/index.html"`, `"/assets/style.css"`).
    #[inline]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Strict MIME `Content-Type` header value mapped from file extension.
    #[inline]
    pub fn content_type(&self) -> &'static str {
        self.content_type
    }

    /// Quoted HTTP `ETag` anchored to the BLAKE3 Merkle root commitment.
    #[inline]
    pub fn etag(&self) -> &str {
        &self.etag
    }

    /// 32-byte BLAKE3 Merkle root commitment.
    #[inline]
    pub fn root_hash(&self) -> [u8; 32] {
        self.merkle.root_commitment()
    }

    /// Exact byte length of this asset.
    #[inline]
    pub fn total_len(&self) -> u64 {
        self.merkle.total_len()
    }

    /// Raw asset bytes.
    #[inline]
    pub fn data(&self) -> &[u8] {
        self.merkle.data()
    }

    /// Underlying precomputed `MerkleObject`.
    #[inline]
    pub fn merkle(&self) -> &MerkleObject {
        &self.merkle
    }

    /// Build the authenticated `MerkleManifest` and ordered `MerkleChunkProof`
    /// sequence for streaming over `rnet-app`.
    pub fn build_manifest_and_chunks(
        &self,
    ) -> Result<(MerkleManifest, Vec<MerkleChunkProof>), SiteFsError> {
        let chunks = self.merkle.all_chunk_proofs()?;
        Ok((self.merkle.manifest(), chunks))
    }
}

/// Immutable in-memory catalog of BLAKE3 Merkle-committed static site assets.
#[derive(Clone, Debug)]
pub struct StaticSiteCatalog {
    assets: BTreeMap<String, SiteAsset>,
    by_hash: BTreeMap<[u8; 32], String>,
    total_bytes: usize,
    skipped_symlinks: usize,
    skipped_hidden_or_invalid: usize,
}

impl StaticSiteCatalog {
    /// Load a static site directory with hardened default bounds (`SiteCatalogConfig::default()`).
    pub fn load(root_dir: &Path) -> Result<Self, SiteFsError> {
        Self::load_with_config(root_dir, SiteCatalogConfig::default())
    }

    /// Load a static site directory enforcing `config` bounds and strict
    /// symlink/traversal/dotfile exclusion.
    pub fn load_with_config(
        root_dir: &Path,
        config: SiteCatalogConfig,
    ) -> Result<Self, SiteFsError> {
        config.validate()?;
        let canonical_root =
            fs::canonicalize(root_dir).map_err(|e| SiteFsError::IoError(e.to_string()))?;
        let root_md =
            fs::metadata(&canonical_root).map_err(|e| SiteFsError::IoError(e.to_string()))?;
        if !root_md.is_dir() {
            return Err(SiteFsError::RootNotDirectory);
        }

        let mut catalog = Self {
            assets: BTreeMap::new(),
            by_hash: BTreeMap::new(),
            total_bytes: 0,
            skipped_symlinks: 0,
            skipped_hidden_or_invalid: 0,
        };

        let mut rel_segments = Vec::new();
        catalog.walk_dir(&canonical_root, &canonical_root, &mut rel_segments, 0, config)?;
        Ok(catalog)
    }

    /// Construct a `StaticSiteCatalog` directly from canonical `(url_path, bytes)` pairs.
    pub fn from_entries(
        entries: Vec<(String, Vec<u8>)>,
        config: SiteCatalogConfig,
    ) -> Result<Self, SiteFsError> {
        config.validate()?;
        let mut catalog = Self {
            assets: BTreeMap::new(),
            by_hash: BTreeMap::new(),
            total_bytes: 0,
            skipped_symlinks: 0,
            skipped_hidden_or_invalid: 0,
        };
        for (raw_path, bytes) in entries {
            let canonical = normalize_http_path(&raw_path)?;
            catalog.insert_asset(canonical, bytes, config)?;
        }
        Ok(catalog)
    }

    /// Number of cataloged static files.
    #[inline]
    pub fn len(&self) -> usize {
        self.assets.len()
    }

    /// Returns `true` if no static files were cataloged.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.assets.is_empty()
    }

    /// Total aggregate bytes across all cataloged files.
    #[inline]
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Count of symlinks skipped fail-closed during directory loading.
    #[inline]
    pub fn skipped_symlinks(&self) -> usize {
        self.skipped_symlinks
    }

    /// Count of dotfiles, hidden directories, or invalid filenames skipped during loading.
    #[inline]
    pub fn skipped_hidden_or_invalid(&self) -> usize {
        self.skipped_hidden_or_invalid
    }

    /// Iterate all canonical URL paths in deterministic lexicographical order.
    pub fn paths(&self) -> impl Iterator<Item = &str> {
        self.assets.keys().map(String::as_str)
    }

    /// Lookup an asset by an untrusted HTTP request path (validates and
    /// normalizes fail-closed, resolving `/` and trailing `/` to `index.html`,
    /// and cleanly checking directory `/index.html` fallback for bare directory paths).
    pub fn lookup(&self, raw_http_path: &str) -> Result<Option<&SiteAsset>, SiteFsError> {
        let canonical = normalize_http_path(raw_http_path)?;
        if let Some(asset) = self.assets.get(&canonical) {
            return Ok(Some(asset));
        }
        // Fallback for bare directory URLs like "/about" -> "/about/index.html".
        if !canonical.ends_with("/index.html") {
            let candidate = format!("{canonical}/index.html");
            if candidate.len() <= MAX_HTTP_PATH_LEN {
                if let Some(asset) = self.assets.get(&candidate) {
                    return Ok(Some(asset));
                }
            }
        }
        Ok(None)
    }

    /// Exact lookup by an already-canonical URL path (e.g. `"/index.html"`).
    pub fn get_exact(&self, canonical_path: &str) -> Option<&SiteAsset> {
        self.assets.get(canonical_path)
    }

    /// Optional custom `/404.html` asset if present in the static site catalog.
    pub fn not_found_asset(&self) -> Option<&SiteAsset> {
        self.assets.get("/404.html")
    }

    /// Lookup an asset by its 32-byte BLAKE3 Merkle root commitment.
    pub fn get_by_hash(&self, root_hash: &[u8; 32]) -> Option<&SiteAsset> {
        let path = self.by_hash.get(root_hash)?;
        self.assets.get(path)
    }

    fn walk_dir(
        &mut self,
        canonical_root: &Path,
        current_dir: &Path,
        rel_segments: &mut Vec<String>,
        depth: usize,
        config: SiteCatalogConfig,
    ) -> Result<(), SiteFsError> {
        if depth > config.max_dir_depth {
            return Err(SiteFsError::LimitExceeded("directory depth exceeded"));
        }

        let mut entries: Vec<(String, PathBuf, fs::FileType)> = Vec::new();
        let read_dir =
            fs::read_dir(current_dir).map_err(|e| SiteFsError::IoError(e.to_string()))?;
        for item in read_dir {
            let entry = item.map_err(|e| SiteFsError::IoError(e.to_string()))?;
            // `entry.file_type()` uses `lstat` and NEVER follows symlinks.
            let ft = entry
                .file_type()
                .map_err(|e| SiteFsError::IoError(e.to_string()))?;
            if ft.is_symlink() {
                self.skipped_symlinks = self.skipped_symlinks.saturating_add(1);
                continue;
            }
            let Some(name_str) = entry.file_name().to_str().map(str::to_string) else {
                self.skipped_hidden_or_invalid = self.skipped_hidden_or_invalid.saturating_add(1);
                continue;
            };
            if !is_safe_fs_segment(&name_str) {
                self.skipped_hidden_or_invalid = self.skipped_hidden_or_invalid.saturating_add(1);
                continue;
            }
            entries.push((name_str, entry.path(), ft));
        }
        // Sort lexicographically for deterministic traversal order.
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, path, ft) in entries {
            if ft.is_dir() {
                if depth >= config.max_dir_depth {
                    return Err(SiteFsError::LimitExceeded("directory depth exceeded"));
                }
                let canon_sub =
                    fs::canonicalize(&path).map_err(|e| SiteFsError::IoError(e.to_string()))?;
                if !canon_sub.starts_with(canonical_root) {
                    return Err(SiteFsError::InvalidPath);
                }
                rel_segments.push(name);
                let res = self.walk_dir(
                    canonical_root,
                    &canon_sub,
                    rel_segments,
                    depth + 1,
                    config,
                );
                rel_segments.pop();
                res?;
            } else if ft.is_file() {
                // Re-check canonical path containment (blocks TOCTOU symlink swaps).
                let canon_file =
                    fs::canonicalize(&path).map_err(|e| SiteFsError::IoError(e.to_string()))?;
                if !canon_file.starts_with(canonical_root) {
                    return Err(SiteFsError::InvalidPath);
                }
                // Check lstat again on entry path before open to minimize swap window.
                let lmd = fs::symlink_metadata(&path)
                    .map_err(|e| SiteFsError::IoError(e.to_string()))?;
                if lmd.file_type().is_symlink() {
                    self.skipped_symlinks = self.skipped_symlinks.saturating_add(1);
                    continue;
                }

                let file = open_regular_nofollow(&canon_file)?;
                let md = file
                    .metadata()
                    .map_err(|e| SiteFsError::IoError(e.to_string()))?;
                if !md.is_file() {
                    self.skipped_hidden_or_invalid =
                        self.skipped_hidden_or_invalid.saturating_add(1);
                    continue;
                }
                // Defeat symlink-swap TOCTOU between lstat and open by pinning (dev, ino).
                #[cfg(unix)]
                {
                    if md.dev() != lmd.dev() || md.ino() != lmd.ino() {
                        return Err(SiteFsError::InvalidPath);
                    }
                }
                if md.len() > config.max_file_bytes as u64 {
                    return Err(SiteFsError::LimitExceeded("file exceeds max_file_bytes"));
                }

                // Bounded read using `take(max + 1)` protects against growing files.
                let cap = usize::try_from(md.len())
                    .unwrap_or(0)
                    .min(config.max_file_bytes);
                let mut buf = Vec::with_capacity(cap);
                let limit_plus_one = (config.max_file_bytes as u64).saturating_add(1);
                file.take(limit_plus_one)
                    .read_to_end(&mut buf)
                    .map_err(|e| SiteFsError::IoError(e.to_string()))?;
                if buf.len() > config.max_file_bytes {
                    return Err(SiteFsError::LimitExceeded("file exceeds max_file_bytes"));
                }

                rel_segments.push(name);
                let url_path = format!("/{}", rel_segments.join("/"));
                rel_segments.pop();
                if url_path.len() > MAX_HTTP_PATH_LEN {
                    return Err(SiteFsError::LimitExceeded("asset path exceeds max length"));
                }
                // Confirm compatibility with strict HTTP normalization and `rnet-app`.
                let canonical_url = normalize_http_path(&url_path)?;
                self.insert_asset(canonical_url, buf, config)?;
            } else {
                // Skip FIFOs, sockets, and device nodes without opening them.
                self.skipped_hidden_or_invalid = self.skipped_hidden_or_invalid.saturating_add(1);
            }
        }
        Ok(())
    }

    fn insert_asset(
        &mut self,
        canonical_url: String,
        bytes: Vec<u8>,
        config: SiteCatalogConfig,
    ) -> Result<(), SiteFsError> {
        // Fail closed on duplicate canonical paths (prevents total_bytes drift & stale by_hash).
        if self.assets.contains_key(&canonical_url) {
            return Err(SiteFsError::InvalidPath);
        }
        if self.assets.len() >= config.max_files {
            return Err(SiteFsError::LimitExceeded("site file count exceeded"));
        }
        if bytes.len() > config.max_file_bytes {
            return Err(SiteFsError::LimitExceeded("file exceeds max_file_bytes"));
        }
        let next_total = self
            .total_bytes
            .checked_add(bytes.len())
            .ok_or(SiteFsError::LimitExceeded("total site bytes overflow"))?;
        if next_total > config.max_total_bytes {
            return Err(SiteFsError::LimitExceeded("total site bytes exceeded"));
        }

        let merkle = MerkleObject::from_bytes(bytes, config.chunk_size)?;
        let root_hash = merkle.root_commitment();
        let etag = etag_for(&root_hash);
        let content_type = content_type_for_path(&canonical_url);

        self.by_hash
            .entry(root_hash)
            .or_insert_with(|| canonical_url.clone());
        self.assets.insert(
            canonical_url.clone(),
            SiteAsset {
                path: canonical_url,
                content_type,
                etag,
                merkle,
            },
        );
        self.total_bytes = next_total;
        Ok(())
    }
}

/// Format a quoted HTTP `ETag` directly from a 32-byte BLAKE3 Merkle root commitment.
pub fn etag_for(root_hash: &[u8; 32]) -> String {
    format!("\"{}\"", hex::encode(root_hash))
}

/// Normalize and strictly validate an untrusted HTTP request path fail-closed.
///
/// Enforces:
/// - Non-empty, `<= MAX_HTTP_PATH_LEN`, begins with `'/'`.
/// - ALL raw bytes (including any `?query` suffix!) MUST be strict printable
///   ASCII `0x21..=0x7E` — rejecting NUL, `\r`, `\n`, spaces, C0/C1 controls,
///   DEL `0x7F`, non-ASCII UTF-8, backslashes `'\\'`, and fragments `'#'`.
/// - Strips `?query` ONLY AFTER validating the full raw target.
/// - Rejects percent-encoded traversal, separator, control, or meta escapes
///   (`%2e`, `%2f`, `%5c`, `%25`, `%3f`, `%23`, `< 0x21`, `>= 0x7F`, or invalid `%`).
/// - Rejects empty internal segments (`"//"`), `"."`, `".."`, and any dot-prefixed
///   hidden segment (`".git"`, `".env"`, `".htaccess"`).
/// - Maps `"/"` -> `"/index.html"` and `"/dir/"` -> `"/dir/index.html"`.
pub fn normalize_http_path(raw: &str) -> Result<String, SiteFsError> {
    let raw_bytes = raw.as_bytes();
    if raw_bytes.is_empty() || raw_bytes.len() > MAX_HTTP_PATH_LEN || raw_bytes[0] != b'/' {
        return Err(SiteFsError::InvalidPath);
    }

    // Validate EVERY raw byte (including query string) before splitting at '?'.
    for &b in raw_bytes {
        if !(0x21..=0x7E).contains(&b) || matches!(b, b'\\' | b'#') {
            return Err(SiteFsError::InvalidPath);
        }
    }

    let path_part = match raw.find('?') {
        Some(idx) => &raw[..idx],
        None => raw,
    };
    if path_part.is_empty() || !path_part.starts_with('/') {
        return Err(SiteFsError::InvalidPath);
    }
    // Since on-disk catalog names forbid '%', reject ANY percent-encoding before '?'
    // (defeats /%5fheaders, /_%68eaders, /%2e%2e, double-encoding; query strings after '?'
    // remain unaffected).
    if path_part.as_bytes().contains(&b'%') {
        return Err(SiteFsError::InvalidPath);
    }

    if path_part == "/" {
        return Ok("/index.html".to_string());
    }

    let trailing_slash = path_part.ends_with('/');
    let trimmed = if trailing_slash {
        &path_part[1..path_part.len() - 1]
    } else {
        &path_part[1..]
    };
    if trimmed.is_empty() {
        // e.g. "//"
        return Err(SiteFsError::InvalidPath);
    }

    for seg in trimmed.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.starts_with('.')
            || seg.ends_with('.')
            || is_reserved_meta_filename(seg)
        {
            return Err(SiteFsError::InvalidPath);
        }
    }

    if trailing_slash {
        let out = format!("{path_part}index.html");
        if out.len() > MAX_HTTP_PATH_LEN {
            return Err(SiteFsError::InvalidPath);
        }
        Ok(out)
    } else {
        Ok(path_part.to_string())
    }
}

/// Map a canonical asset path's extension to a strict `Content-Type` header.
pub fn content_type_for_path(path: &str) -> &'static str {
    let filename = path.rsplit('/').next().unwrap_or(path);
    let Some(ext) = filename.rsplit_once('.').map(|(_, e)| e) else {
        return "application/octet-stream";
    };
    match ext.to_ascii_lowercase().as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "json" => "application/json; charset=utf-8",
        "txt" => "text/plain; charset=utf-8",
        "xml" => "application/xml; charset=utf-8",
        "pdf" => "application/pdf",
        "webmanifest" => "application/manifest+json; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// Open a regular file without following symlinks on Linux x86/x86_64
/// (`O_NOFOLLOW = 0x20000`), paired with post-open `(dev, ino)` verification.
fn open_regular_nofollow(path: &Path) -> Result<File, SiteFsError> {
    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        const O_NOFOLLOW_LINUX_X86: i32 = 0x20000;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW_LINUX_X86)
            .open(path)
            .map_err(|e| SiteFsError::IoError(e.to_string()))
    }
    #[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86"))))]
    {
        File::open(path).map_err(|e| SiteFsError::IoError(e.to_string()))
    }
}

/// Platform metadata filenames that MUST NEVER be cataloged or served
/// (matches RedeemedAegis M-05).
#[inline]
fn is_reserved_meta_filename(seg: &str) -> bool {
    seg.eq_ignore_ascii_case("_headers") || seg.eq_ignore_ascii_case("_redirects")
}

/// Validate a single on-disk filename or directory segment.
fn is_safe_fs_segment(seg: &str) -> bool {
    let b = seg.as_bytes();
    if b.is_empty() || b[0] == b'.' || seg.ends_with('.') || is_reserved_meta_filename(seg) {
        return false;
    }
    b.iter()
        .all(|&c| (0x21..=0x7E).contains(&c) && !matches!(c, b'/' | b'\\' | b'?' | b'#' | b'%'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rnet_app::IncrementalMerkleVerifier;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn scratch_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "rnet_site_fs_test_{}_{}_{}",
            std::process::id(),
            tag,
            n
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn normalize_path_valid_and_adversarial_cases() {
        assert_eq!(normalize_http_path("/").unwrap(), "/index.html");
        assert_eq!(normalize_http_path("/?v=123").unwrap(), "/index.html");
        assert_eq!(normalize_http_path("/?q=a%20b").unwrap(), "/index.html");
        assert_eq!(normalize_http_path("/about/").unwrap(), "/about/index.html");
        assert_eq!(
            normalize_http_path("/about/?tab=bio&x=1").unwrap(),
            "/about/index.html"
        );
        assert_eq!(
            normalize_http_path("/assets/app.js?v=42").unwrap(),
            "/assets/app.js"
        );

        let hostile = [
            "",
            "index.html",
            "//",
            "/a//b",
            "/..",
            "/../etc/passwd",
            "/a/b/../../secret",
            "/./index.html",
            "/.git/config",
            "/.env",
            "/sub/.htaccess",
            "/_headers",
            "/_HEADERS",
            "/_redirects",
            "/sub/_headers",
            "/sub/_Redirects",
            "/%5fheaders",
            "/_%68eaders",
            "/%5fredirects",
            "/_headers.",
            "/index.html.",
            "/sub./index.html",
            "/%2e%2e/secret",
            "/%2E%2E/secret",
            "/a/%2f/b",
            "/a/%5c/b",
            "/a%00b",
            "/a\r\nX-Injected: 1",
            "/a\nfoo",
            "/a\0b",
            "/a\\b",
            "/index.html#frag",
            "/index.html?x=1\r\nEvil: 1",
            "/index.html?x=1\u{0085}bad",
            "/index.html?x=a#b",
            "/caf\u{00e9}.html",
            "/bad%2",
            "/bad%ZZ",
            "/space file.html",
            "/a%20b",
            "/a%252e%252e/x",
            "/a%3fadmin=1",
            "/a%23frag",
        ];
        for bad in hostile {
            assert_eq!(
                normalize_http_path(bad),
                Err(SiteFsError::InvalidPath),
                "hostile path unexpectedly accepted: {bad:?}"
            );
        }
    }

    #[test]
    fn content_types_and_etag() {
        assert_eq!(content_type_for_path("/index.html"), "text/html; charset=utf-8");
        assert_eq!(content_type_for_path("/style.CSS"), "text/css; charset=utf-8");
        assert_eq!(content_type_for_path("/app.mjs"), "text/javascript; charset=utf-8");
        assert_eq!(content_type_for_path("/logo.svg"), "image/svg+xml");
        assert_eq!(content_type_for_path("/doc.pdf"), "application/pdf");
        assert_eq!(
            content_type_for_path("/site.webmanifest"),
            "application/manifest+json; charset=utf-8"
        );
        assert_eq!(
            content_type_for_path("/blob.unknown"),
            "application/octet-stream"
        );

        let h = [0xABu8; 32];
        let tag = etag_for(&h);
        assert_eq!(tag, format!("\"{}\"", hex::encode(h)));
    }

    #[test]
    fn catalog_loads_valid_skips_dotfiles_and_symlinks_and_verifies_merkle() {
        let dir = scratch_dir("catalog");
        let outside = scratch_dir("outside");
        fs::write(outside.join("secret.txt"), b"TOP-SECRET").unwrap();

        fs::create_dir_all(dir.join("about")).unwrap();
        fs::create_dir_all(dir.join("assets")).unwrap();
        fs::create_dir_all(dir.join(".git")).unwrap();
        fs::write(dir.join("index.html"), b"<h1>Hello Sovereign Web</h1>").unwrap();
        fs::write(dir.join("about/index.html"), b"<p>About</p>").unwrap();
        let big_js = vec![b'j'; 9_000];
        fs::write(dir.join("assets/app.js"), &big_js).unwrap();
        // Hidden dotfiles / dotdirs and platform metadata files must be skipped fail-closed!
        fs::write(dir.join(".env"), b"DB_PASS=nope").unwrap();
        fs::write(dir.join(".git/config"), b"[core]").unwrap();
        fs::write(dir.join("assets/.htaccess"), b"deny all").unwrap();
        fs::write(dir.join("_headers"), b"/*\n  X-Frame-Options: DENY\n").unwrap();
        fs::write(dir.join("_redirects"), b"/old /new 301\n").unwrap();

        // Attempt to plant a symlink pointing outside the root (best-effort on Windows).
        #[cfg(unix)]
        let symlink_created =
            std::os::unix::fs::symlink(outside.join("secret.txt"), dir.join("escape.txt")).is_ok();
        #[cfg(windows)]
        let symlink_created =
            std::os::windows::fs::symlink_file(outside.join("secret.txt"), dir.join("escape.txt"))
                .is_ok();

        let catalog = StaticSiteCatalog::load(&dir).unwrap();
        assert_eq!(catalog.len(), 3);
        assert!(catalog.skipped_hidden_or_invalid() >= 5);
        if symlink_created {
            assert_eq!(catalog.skipped_symlinks(), 1);
            assert!(catalog.lookup("/escape.txt").unwrap().is_none());
        }

        // Hidden and reserved platform metadata files are never cataloged and fail closed.
        assert_eq!(catalog.lookup("/.env").unwrap_err(), SiteFsError::InvalidPath);
        assert_eq!(
            catalog.lookup("/.git/config").unwrap_err(),
            SiteFsError::InvalidPath
        );
        assert_eq!(
            catalog.lookup("/assets/.htaccess").unwrap_err(),
            SiteFsError::InvalidPath
        );
        assert_eq!(
            catalog.lookup("/_headers").unwrap_err(),
            SiteFsError::InvalidPath
        );
        assert_eq!(
            catalog.lookup("/_redirects").unwrap_err(),
            SiteFsError::InvalidPath
        );

        // "/" -> "/index.html", "/about/" and "/about" -> "/about/index.html"
        let idx = catalog.lookup("/").unwrap().unwrap();
        assert_eq!(idx.path(), "/index.html");
        assert_eq!(idx.content_type(), "text/html; charset=utf-8");
        assert_eq!(idx.data(), b"<h1>Hello Sovereign Web</h1>");

        let about_slash = catalog.lookup("/about/").unwrap().unwrap();
        let about_bare = catalog.lookup("/about").unwrap().unwrap();
        assert_eq!(about_slash.root_hash(), about_bare.root_hash());

        // Multi-chunk Merkle verification works cleanly.
        let js = catalog.lookup("/assets/app.js?v=1").unwrap().unwrap();
        assert_eq!(js.content_type(), "text/javascript; charset=utf-8");
        let (manifest, proofs) = js.build_manifest_and_chunks().unwrap();
        assert_eq!(proofs.len(), 3); // ceil(9000 / 4096) = 3
        let mut verifier = IncrementalMerkleVerifier::new(js.root_hash(), manifest).unwrap();
        let mut reassembled = Vec::new();
        for p in &proofs {
            reassembled.extend_from_slice(verifier.verify_next_chunk(p).unwrap());
        }
        assert_eq!(verifier.finish().unwrap(), js.root_hash());
        assert_eq!(reassembled, big_js);
        assert_eq!(
            catalog.get_by_hash(&js.root_hash()).unwrap().path(),
            "/assets/app.js"
        );

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn catalog_enforces_file_count_file_size_total_size_and_depth_caps() {
        let dir = scratch_dir("caps");
        fs::write(dir.join("a.txt"), vec![b'a'; 64]).unwrap();
        fs::write(dir.join("b.txt"), vec![b'b'; 64]).unwrap();

        // Exceeds max_files = 1
        assert!(matches!(
            StaticSiteCatalog::load_with_config(
                &dir,
                SiteCatalogConfig {
                    max_files: 1,
                    ..SiteCatalogConfig::default()
                }
            ),
            Err(SiteFsError::LimitExceeded(_))
        ));

        // Exceeds max_file_bytes = 32
        assert!(matches!(
            StaticSiteCatalog::load_with_config(
                &dir,
                SiteCatalogConfig {
                    max_file_bytes: 32,
                    ..SiteCatalogConfig::default()
                }
            ),
            Err(SiteFsError::LimitExceeded(_))
        ));

        // Exceeds max_total_bytes = 100
        assert!(matches!(
            StaticSiteCatalog::load_with_config(
                &dir,
                SiteCatalogConfig {
                    max_file_bytes: 64,
                    max_total_bytes: 100,
                    ..SiteCatalogConfig::default()
                }
            ),
            Err(SiteFsError::LimitExceeded(_))
        ));

        // Exceeds max_dir_depth = 1
        fs::create_dir_all(dir.join("d1/d2")).unwrap();
        fs::write(dir.join("d1/d2/c.txt"), b"deep").unwrap();
        assert!(matches!(
            StaticSiteCatalog::load_with_config(
                &dir,
                SiteCatalogConfig {
                    max_dir_depth: 1,
                    ..SiteCatalogConfig::default()
                }
            ),
            Err(SiteFsError::LimitExceeded(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn from_entries_rejects_duplicate_canonical_paths() {
        let res = StaticSiteCatalog::from_entries(
            vec![
                ("/".to_string(), b"first".to_vec()),
                ("/index.html".to_string(), b"second".to_vec()),
            ],
            SiteCatalogConfig::default(),
        );
        assert_eq!(res.unwrap_err(), SiteFsError::InvalidPath);
    }
}
