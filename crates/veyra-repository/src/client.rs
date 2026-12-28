//! Repository client: fetch metadata, verify TUF, resolve and install packages.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use time::OffsetDateTime;

use veyra_core::error::{Result, VeyraError};
use veyra_core::hash::sha256_bytes;
use veyra_core::time::now_rfc3339;
use veyra_package::Package;

use crate::config::{RepositoryConfig, RepositoryConfigStore};
use crate::metadata::{
    Catalog, RepositoryMetadata, RevocationList, CATALOG_SCHEMA,
};
use crate::oci::OciLayoutStore;
use crate::tuf::{
    parse_signed, verify_root, verify_snapshot, verify_targets, verify_timestamp, RootMetadata,
    Signed, SnapshotMetadata, TargetsMetadata, TimestampMetadata,
};

/// A source of repository files: local directory or HTTP(S).
pub trait Fetcher {
    fn fetch(&self, path: &str) -> Result<Vec<u8>>;
}

/// Local directory fetcher.
pub struct LocalFetcher {
    root: PathBuf,
}

impl LocalFetcher {
    pub fn new(root: PathBuf) -> Self {
        LocalFetcher { root }
    }
}

impl Fetcher for LocalFetcher {
    fn fetch(&self, path: &str) -> Result<Vec<u8>> {
        let full = self.root.join(path);
        std::fs::read(&full).map_err(|source| VeyraError::Io {
            path: full,
            source,
        })
    }
}

/// HTTP(S) fetcher using `reqwest` blocking client.
pub struct HttpFetcher {
    base: String,
    client: reqwest::blocking::Client,
}

impl HttpFetcher {
    pub fn new(base: &str) -> Result<Self> {
        let client = reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_secs(60))
            .build()
            .map_err(|e| VeyraError::Other(format!("http client: {e}")))?;
        Ok(HttpFetcher {
            base: base.trim_end_matches('/').to_string(),
            client,
        })
    }
}

impl Fetcher for HttpFetcher {
    fn fetch(&self, path: &str) -> Result<Vec<u8>> {
        let url = format!("{}/{}", self.base, path.trim_start_matches('/'));
        let response = self
            .client
            .get(&url)
            .send()
            .map_err(|e| VeyraError::Other(format!("GET {url}: {e}")))?;
        if !response.status().is_success() {
            return Err(VeyraError::Other(format!(
                "GET {url}: HTTP {}",
                response.status()
            )));
        }
        response
            .bytes()
            .map(|b| b.to_vec())
            .map_err(|e| VeyraError::Other(format!("GET {url}: {e}")))
    }
}

/// Verified TUF metadata for a repository.
#[derive(Debug, Clone)]
pub struct VerifiedMetadata {
    pub root: Signed<RootMetadata>,
    pub targets: Signed<TargetsMetadata>,
    pub snapshot: Signed<SnapshotMetadata>,
    pub timestamp: Signed<TimestampMetadata>,
}

/// A repository client bound to a configured repository.
pub struct RepositoryClient {
    pub config: RepositoryConfig,
    fetcher: Box<dyn Fetcher>,
}

impl RepositoryClient {
    /// Create a client for a configured repository.
    pub fn new(config: RepositoryConfig) -> Result<Self> {
        let fetcher: Box<dyn Fetcher> = if config.kind == "local" {
            Box::new(LocalFetcher::new(PathBuf::from(&config.location)))
        } else {
            Box::new(HttpFetcher::new(&config.location)?)
        };
        Ok(RepositoryClient { config, fetcher })
    }

    /// Create a client with an explicit fetcher (used by tests).
    pub fn with_fetcher(config: RepositoryConfig, fetcher: Box<dyn Fetcher>) -> Self {
        RepositoryClient { config, fetcher }
    }

    /// Fetch and verify TUF metadata.
    pub fn fetch_verified_metadata(&self) -> Result<VerifiedMetadata> {
        let now = OffsetDateTime::now_utc();

        let root_bytes = self.fetcher.fetch("veyra/tuf/root.json")?;
        let root: Signed<RootMetadata> = parse_signed(&root_bytes)?;
        verify_root(&root)?;

        // Trust on first use: the root key must match the configured anchor.
        let root_key_ids: Vec<&String> = root.signed.roles["root"].keyids.iter().collect();
        if !root_key_ids
            .iter()
            .any(|id| id.as_str() == self.config.root_key_id)
        {
            return Err(VeyraError::SignatureInvalid(format!(
                "root key '{}' is not trusted by this repository configuration",
                self.config.root_key_id
            )));
        }

        let timestamp_bytes = self.fetcher.fetch("veyra/tuf/timestamp.json")?;
        let timestamp: Signed<TimestampMetadata> = parse_signed(&timestamp_bytes)?;
        let trusted_ts = self
            .config
            .trusted_versions
            .get("timestamp.json")
            .copied();
        verify_timestamp(&timestamp, &root.signed, now, trusted_ts)?;

        let snapshot_bytes = self.fetcher.fetch("veyra/tuf/snapshot.json")?;
        let snapshot: Signed<SnapshotMetadata> = parse_signed(&snapshot_bytes)?;
        let trusted_snap = self
            .config
            .trusted_versions
            .get("snapshot.json")
            .copied();
        verify_snapshot(&snapshot, &root.signed, &timestamp, now, trusted_snap)?;

        let targets_bytes = self.fetcher.fetch("veyra/tuf/targets.json")?;
        let targets: Signed<TargetsMetadata> = parse_signed(&targets_bytes)?;
        let trusted_targets = self
            .config
            .trusted_versions
            .get("targets.json")
            .copied();
        verify_targets(&targets, &root.signed, &snapshot, now, trusted_targets)?;

        Ok(VerifiedMetadata {
            root,
            targets,
            snapshot,
            timestamp,
        })
    }

    /// Fetch and verify the catalog.
    pub fn fetch_catalog(&self, metadata: &VerifiedMetadata) -> Result<Catalog> {
        let bytes = self.fetcher.fetch("veyra/metadata/catalog.json")?;
        let description = metadata
            .targets
            .signed
            .targets
            .get("catalog.json")
            .ok_or_else(|| {
                VeyraError::SignatureInvalid("targets metadata has no catalog.json".to_string())
            })?;
        crate::tuf::verify_target_bytes(description, &bytes)?;
        let catalog = Catalog::from_json(&bytes)?;
        if catalog.schema != CATALOG_SCHEMA {
            return Err(VeyraError::UnsupportedSchema(catalog.schema));
        }
        Ok(catalog)
    }

    /// Fetch and verify the revocation list, if present.
    pub fn fetch_revocations(&self, metadata: &VerifiedMetadata) -> Result<Option<RevocationList>> {
        let Some(description) = metadata.targets.signed.targets.get("revocations.json") else {
            return Ok(None);
        };
        let bytes = self.fetcher.fetch("veyra/metadata/revocations.json")?;
        crate::tuf::verify_target_bytes(description, &bytes)?;
        Ok(Some(RevocationList::from_json(&bytes)?))
    }

    /// Fetch and verify a package by ID and version.
    pub fn fetch_package(
        &self,
        metadata: &VerifiedMetadata,
        id: &str,
        version: &str,
    ) -> Result<Vec<u8>> {
        let target_name = format!("packages/{id}/{version}/{id}");
        let description = metadata
            .targets
            .signed
            .targets
            .get(&target_name)
            .ok_or_else(|| {
                VeyraError::AppNotFound(format!(
                    "package {id} {version} is not listed in targets metadata"
                ))
            })?;
        // Fetch the package blob from the OCI layout by its SHA-256 digest.
        let digest = description
            .hashes
            .get("sha256")
            .ok_or_else(|| {
                VeyraError::SignatureInvalid(format!(
                    "targets entry for {target_name} has no sha256 hash"
                ))
            })?;
        let bytes = self.fetcher.fetch(&format!("blobs/sha256/{digest}"))?;
        crate::tuf::verify_target_bytes(description, &bytes)?;

        // Check the revocation list.
        if let Some(revocations) = self.fetch_revocations(metadata)? {
            let digest = sha256_bytes(&bytes);
            if revocations.is_package_revoked(&digest, OffsetDateTime::now_utc()) {
                return Err(VeyraError::SignatureInvalid(format!(
                    "package {id} {version} is revoked"
                )));
            }
        }
        Ok(bytes)
    }

    /// Fetch and verify the per-package file manifest for differential updates.
    ///
    /// Returns `Ok(None)` when the repository does not publish a file manifest
    /// for this package version (older repositories).
    pub fn fetch_file_manifest(
        &self,
        metadata: &VerifiedMetadata,
        id: &str,
        version: &str,
    ) -> Result<Option<crate::files::PackageFileManifest>> {
        let target_name = format!("files/{id}/{version}.json");
        let Some(description) = metadata.targets.signed.targets.get(&target_name) else {
            return Ok(None);
        };
        let digest = description
            .hashes
            .get("sha256")
            .ok_or_else(|| {
                VeyraError::SignatureInvalid(format!(
                    "targets entry for {target_name} has no sha256 hash"
                ))
            })?;
        let bytes = self.fetcher.fetch(&format!("blobs/sha256/{digest}"))?;
        crate::tuf::verify_target_bytes(description, &bytes)?;
        Ok(Some(crate::files::PackageFileManifest::from_json(&bytes)?))
    }

    /// Fetch a single content blob by digest, verifying its SHA-256.
    pub fn fetch_blob(&self, digest: &str) -> Result<Vec<u8>> {
        let bytes = self.fetcher.fetch(&format!("blobs/sha256/{digest}"))?;
        let actual = sha256_bytes(&bytes);
        if actual != digest {
            return Err(VeyraError::ChecksumMismatch {
                path: format!("blobs/sha256/{digest}"),
                expected: digest.to_string(),
                actual,
            });
        }
        Ok(bytes)
    }
}

/// Result of resolving an application ID across repositories.
#[derive(Debug, Clone)]
pub struct ResolvedCandidate {
    pub repository: String,
    pub priority: u8,
    pub id: String,
    pub version: String,
}

/// Resolve an application ID across configured repositories using priority
/// rules (`repository.md` Section 4.3).
pub fn resolve_application(
    configs: &[RepositoryConfig],
    id: &str,
) -> Result<Vec<ResolvedCandidate>> {
    let mut candidates = Vec::new();
    for config in configs {
        let client = RepositoryClient::new(config.clone())?;
        let metadata = client.fetch_verified_metadata()?;
        let catalog = client.fetch_catalog(&metadata)?;
        if let Some(entry) = catalog.find(id) {
            if let Some(version) = entry.versions.last() {
                candidates.push(ResolvedCandidate {
                    repository: config.name.clone(),
                    priority: config.priority_for(id),
                    id: id.to_string(),
                    version: version.clone(),
                });
            }
        }
    }
    candidates.sort_by(|a, b| b.priority.cmp(&a.priority));
    Ok(candidates)
}

/// Select the winning candidate, or report ambiguity on a tie.
pub fn select_candidate(candidates: &[ResolvedCandidate]) -> Result<&ResolvedCandidate> {
    if candidates.is_empty() {
        return Err(VeyraError::AppNotFound(
            "application not found in any configured repository".to_string(),
        ));
    }
    let top = candidates[0].priority;
    let tied: Vec<&ResolvedCandidate> = candidates
        .iter()
        .filter(|c| c.priority == top)
        .collect();
    if tied.len() > 1 {
        let names: Vec<&str> = tied.iter().map(|c| c.repository.as_str()).collect();
        return Err(VeyraError::Validation(format!(
            "ambiguous application: multiple repositories with priority {top}: {}",
            names.join(", ")
        )));
    }
    Ok(&candidates[0])
}

/// Add a repository from a local directory or URL.
///
/// Returns the repository configuration after verifying the TUF root.
pub fn add_repository(
    store: &RepositoryConfigStore,
    location: &str,
    confirm: impl FnOnce(&str) -> bool,
) -> Result<RepositoryConfig> {
    let is_local = Path::new(location).is_dir();
    let kind = if is_local { "local" } else { "remote" };

    let fetcher: Box<dyn Fetcher> = if is_local {
        Box::new(LocalFetcher::new(PathBuf::from(location)))
    } else {
        Box::new(HttpFetcher::new(location)?)
    };

    let repo_bytes = fetcher.fetch("veyra/metadata/repository.json")?;
    let metadata = RepositoryMetadata::from_json(&repo_bytes)?;

    let root_bytes = fetcher.fetch("veyra/tuf/root.json")?;
    let root: Signed<RootMetadata> = parse_signed(&root_bytes)?;
    verify_root(&root)?;

    let root_key_id = root
        .signed
        .roles
        .get("root")
        .and_then(|r| r.keyids.first())
        .cloned()
        .ok_or_else(|| VeyraError::SignatureInvalid("root metadata has no root key".to_string()))?;

    if !confirm(&root_key_id) {
        return Err(VeyraError::Other(
            "repository root key was not confirmed".to_string(),
        ));
    }

    let config = RepositoryConfig {
        name: metadata.name.clone(),
        location: location.to_string(),
        kind: kind.to_string(),
        metadata,
        root_key_id,
        priority_override: None,
        trusted_versions: BTreeMap::new(),
        added_at: now_rfc3339(),
        refreshed_at: None,
    };
    store.add(config.clone())?;
    Ok(config)
}

/// Refresh a repository: verify TUF metadata and update trusted versions.
pub fn refresh_repository(
    store: &RepositoryConfigStore,
    name: &str,
) -> Result<RepositoryConfig> {
    let mut config = store
        .load()?
        .find(name)
        .cloned()
        .ok_or_else(|| VeyraError::Validation(format!("repository '{name}' is not configured")))?;

    let client = RepositoryClient::new(config.clone())?;
    let metadata = client.fetch_verified_metadata()?;
    // Also verify the catalog so a broken catalog is detected at refresh time.
    let _ = client.fetch_catalog(&metadata)?;

    config
        .trusted_versions
        .insert("timestamp.json".to_string(), metadata.timestamp.signed.version);
    config
        .trusted_versions
        .insert("snapshot.json".to_string(), metadata.snapshot.signed.version);
    config
        .trusted_versions
        .insert("targets.json".to_string(), metadata.targets.signed.version);
    config.refreshed_at = Some(now_rfc3339());
    store.update(config.clone())?;
    Ok(config)
}

/// Install an application from a configured repository.
///
/// Returns the parsed package and the repository it came from.
pub fn install_from_repository(
    store: &RepositoryConfigStore,
    id: &str,
    version: Option<&str>,
) -> Result<(Package, String)> {
    let configs = store.load()?.repositories;
    if configs.is_empty() {
        return Err(VeyraError::AppNotFound(
            "no repositories are configured".to_string(),
        ));
    }

    let candidates = resolve_application(&configs, id)?;
    let selected = select_candidate(&candidates)?;
    let config = configs
        .iter()
        .find(|c| c.name == selected.repository)
        .ok_or_else(|| VeyraError::Other("selected repository disappeared".to_string()))?;

    let client = RepositoryClient::new(config.clone())?;
    let metadata = client.fetch_verified_metadata()?;
    let version = version.unwrap_or(&selected.version);
    let bytes = client.fetch_package(&metadata, id, version)?;
    let package = Package::from_bytes(&bytes, None)?;
    Ok((package, selected.repository.clone()))
}

/// Result of a differential install from a repository.
#[derive(Debug, Clone)]
pub struct DifferentialInstall {
    pub deployment: veyra_storage::Deployment,
    pub repository: String,
    /// Number of content objects fetched from the repository.
    pub fetched_blobs: usize,
    /// Number of content objects reused from the local content store.
    pub reused_blobs: usize,
    /// Bytes fetched from the repository.
    pub fetched_bytes: u64,
    /// True when the repository had no file manifest and the full package was
    /// installed instead.
    pub full_package_fallback: bool,
}

/// Install or update an application from a configured repository using the
/// per-package file manifest (differential update).
///
/// Only content objects missing from the local content store are fetched.
/// When the repository does not publish a file manifest, this falls back to
/// installing the full package.
pub fn install_from_repository_differential(
    store: &RepositoryConfigStore,
    app: &veyra_storage::InstalledApp,
    id: &str,
    version: Option<&str>,
) -> Result<DifferentialInstall> {
    let configs = store.load()?.repositories;
    if configs.is_empty() {
        return Err(VeyraError::AppNotFound(
            "no repositories are configured".to_string(),
        ));
    }

    let candidates = resolve_application(&configs, id)?;
    let selected = select_candidate(&candidates)?;
    let config = configs
        .iter()
        .find(|c| c.name == selected.repository)
        .ok_or_else(|| VeyraError::Other("selected repository disappeared".to_string()))?;

    let client = RepositoryClient::new(config.clone())?;
    let metadata = client.fetch_verified_metadata()?;
    let version = version.unwrap_or(&selected.version);

    let Some(file_manifest) = client.fetch_file_manifest(&metadata, id, version)? else {
        // Older repository: install the full package.
        let bytes = client.fetch_package(&metadata, id, version)?;
        let package = Package::from_bytes(&bytes, None)?;
        let package_sha256 = sha256_bytes(&bytes);
        let deployment = app.install(&package, &package_sha256)?;
        return Ok(DifferentialInstall {
            deployment,
            repository: selected.repository.clone(),
            fetched_blobs: 0,
            reused_blobs: 0,
            fetched_bytes: bytes.len() as u64,
            full_package_fallback: true,
        });
    };

    // Validate the file manifest against the requested identity.
    if file_manifest.id != id || file_manifest.version != version {
        return Err(VeyraError::Validation(format!(
            "file manifest identity {} {} does not match requested {id} {version}",
            file_manifest.id, file_manifest.version
        )));
    }
    file_manifest.manifest.validate()?;

    // Check the revocation list against the full package digest.
    if let Some(revocations) = client.fetch_revocations(&metadata)? {
        if revocations.is_package_revoked(&file_manifest.package_sha256, OffsetDateTime::now_utc())
        {
            return Err(VeyraError::SignatureInvalid(format!(
                "package {id} {version} is revoked"
            )));
        }
    }

    // Fetch only the content objects that are missing locally.
    let mut fetched_blobs = 0usize;
    let mut reused_blobs = 0usize;
    let mut fetched_bytes = 0u64;
    for digest in file_manifest.digests() {
        if app.store.has(&digest) {
            reused_blobs += 1;
            continue;
        }
        let bytes = client.fetch_blob(&digest)?;
        fetched_bytes += bytes.len() as u64;
        fetched_blobs += 1;
        app.store.put(&bytes)?;
    }

    let files: BTreeMap<String, veyra_storage::DeploymentFile> = file_manifest
        .files
        .iter()
        .map(|(path, entry)| {
            (
                path.clone(),
                veyra_storage::DeploymentFile {
                    sha256: entry.sha256.clone(),
                    mode: entry.mode.clone(),
                    size: entry.size,
                },
            )
        })
        .collect();

    let deployment = app.install_from_files(&veyra_storage::FileManifestInstall {
        id: &file_manifest.id,
        version: &file_manifest.version,
        kind: &file_manifest.kind,
        architectures: &file_manifest.architectures,
        package_sha256: &file_manifest.package_sha256,
        manifest: &file_manifest.manifest,
        files: &files,
        symlinks: &file_manifest.symlinks,
    })?;

    Ok(DifferentialInstall {
        deployment,
        repository: selected.repository.clone(),
        fetched_blobs,
        reused_blobs,
        fetched_bytes,
        full_package_fallback: false,
    })
}

/// Search configured repositories for applications matching `query`.
pub fn search_repositories(
    store: &RepositoryConfigStore,
    query: &str,
) -> Result<Vec<(String, crate::metadata::CatalogEntry)>> {
    let configs = store.load()?.repositories;
    let query_lower = query.to_lowercase();
    let mut results = Vec::new();
    for config in &configs {
        let client = RepositoryClient::new(config.clone())?;
        let metadata = client.fetch_verified_metadata()?;
        let catalog = client.fetch_catalog(&metadata)?;
        for entry in &catalog.applications {
            let matches = entry.id.to_lowercase().contains(&query_lower)
                || entry.name.to_lowercase().contains(&query_lower)
                || entry
                    .summary
                    .as_deref()
                    .map(|s| s.to_lowercase().contains(&query_lower))
                    .unwrap_or(false);
            if matches {
                results.push((config.name.clone(), entry.clone()));
            }
        }
    }
    Ok(results)
}

/// Read a local repository's catalog without TUF verification (for tooling).
pub fn read_local_catalog(root: &Path) -> Result<Catalog> {
    let store = OciLayoutStore::new(root.to_path_buf());
    let bytes = store.read_metadata("catalog.json")?;
    Catalog::from_json(&bytes)
}
