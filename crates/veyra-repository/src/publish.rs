//! Repository publishing: build an OCI Image Layout repository with TUF
//! metadata from packages.

use std::collections::BTreeMap;
use std::path::PathBuf;

use ed25519_dalek::SigningKey;

use veyra_core::error::{Result, VeyraError};
use veyra_core::hash::sha256_bytes;
use veyra_core::time::now_rfc3339;
use veyra_package::Package;

use crate::metadata::{
    Catalog, CatalogEntry, RepositoryMetadata, RevocationList, CATALOG_SCHEMA,
};
use crate::oci::{
    Descriptor, OciLayoutStore, MEDIA_TYPE_CATALOG, MEDIA_TYPE_PACKAGE, MEDIA_TYPE_REPOSITORY,
};
use crate::tuf::{
    build_root, build_snapshot, build_targets, build_timestamp, meta_file, Key, MetaFile, Role,
    Signed, TufSigner, TargetsMetadata, TargetDescription, TimestampMetadata,
};

/// A package to publish into a repository.
#[derive(Debug, Clone)]
pub struct PublishPackage {
    pub id: String,
    pub name: String,
    pub version: String,
    pub summary: Option<String>,
    pub architectures: Vec<String>,
    pub bytes: Vec<u8>,
    /// Longer description shown on application pages.
    pub description: Option<String>,
    pub categories: Vec<String>,
    pub license: Option<String>,
    pub homepage: Option<String>,
    pub permissions: Option<serde_json::Value>,
    pub execution: Option<serde_json::Value>,
    pub runtime: Option<serde_json::Value>,
    pub icon: Option<String>,
}

impl PublishPackage {
    /// Build a publish entry from a parsed package.
    pub fn from_package(package: &Package, bytes: Vec<u8>) -> Self {
        let manifest = &package.manifest;
        let metadata = manifest.metadata.as_ref();
        let description = manifest
            .description
            .clone()
            .or_else(|| metadata.and_then(|m| m.homepage.clone()));
        let categories = metadata
            .and_then(|m| m.categories.clone())
            .unwrap_or_default();
        let license = metadata.and_then(|m| m.license.clone());
        let homepage = metadata.and_then(|m| m.homepage.clone());
        let permissions = manifest
            .permissions
            .as_ref()
            .and_then(|p| serde_json::to_value(p).ok());
        let execution = serde_json::to_value(&manifest.execution).ok();
        let runtime = serde_json::to_value(&manifest.runtime).ok();
        let icon = manifest.desktop.as_ref().and_then(|d| d.icon.clone());
        PublishPackage {
            id: package.descriptor.id.clone(),
            name: manifest.name.clone(),
            version: package.descriptor.version.clone(),
            summary: manifest.description.clone(),
            architectures: package.descriptor.architecture.clone(),
            bytes,
            description,
            categories,
            license,
            homepage,
            permissions,
            execution,
            runtime,
            icon,
        }
    }
}

/// Builds a repository directory with OCI layout and TUF metadata.
pub struct RepositoryBuilder {
    root: PathBuf,
    metadata: RepositoryMetadata,
    signer: TufSigner,
    root_key_id: String,
    targets_key_id: String,
    snapshot_key_id: String,
    timestamp_key_id: String,
    packages: Vec<PublishPackage>,
    revocations: Option<RevocationList>,
    expires: String,
}

impl RepositoryBuilder {
    /// Create a new builder.
    ///
    /// `signing_key` is used for all four TUF roles in this simple single-key
    /// setup. Production repositories should use separate offline root keys.
    pub fn new(root: PathBuf, metadata: RepositoryMetadata, signing_key: SigningKey) -> Self {
        let mut signer = TufSigner::new();
        let key_id = signer.add_key(signing_key);
        RepositoryBuilder {
            root,
            metadata,
            signer,
            root_key_id: key_id.clone(),
            targets_key_id: key_id.clone(),
            snapshot_key_id: key_id.clone(),
            timestamp_key_id: key_id,
            packages: Vec::new(),
            revocations: None,
            expires: "2099-01-01T00:00:00Z".to_string(),
        }
    }

    /// Add a package to publish.
    pub fn add_package(&mut self, package: PublishPackage) {
        self.packages.push(package);
    }

    /// Set a revocation list to publish.
    pub fn set_revocations(&mut self, revocations: RevocationList) {
        self.revocations = Some(revocations);
    }

    /// Build and write the repository.
    pub fn build(self) -> Result<PathBuf> {
        let store = OciLayoutStore::new(self.root.clone());
        store.init()?;

        // 1. Store package blobs and build targets.
        let mut targets: BTreeMap<String, TargetDescription> = BTreeMap::new();
        let mut catalog_entries: BTreeMap<String, CatalogEntry> = BTreeMap::new();

        for pkg in &self.packages {
            let digest = store.put_blob(&pkg.bytes)?;
            let target_name = format!("packages/{}/{}/{}", pkg.id, pkg.version, pkg.id);
            let mut hashes = BTreeMap::new();
            hashes.insert("sha256".to_string(), digest.clone());
            targets.insert(
                target_name.clone(),
                TargetDescription {
                    length: pkg.bytes.len() as u64,
                    hashes,
                },
            );

            // Differential update support: publish a per-package file manifest
            // and store each file's content as a content-addressed blob.
            if let Ok(parsed) = Package::from_bytes(&pkg.bytes, None) {
                if let Ok(content) = parsed.extract_layers() {
                    let file_manifest = crate::files::PackageFileManifest::from_package(
                        &parsed,
                        &content,
                        &digest,
                    );
                    for file in content.files.values() {
                        store.put_blob(file)?;
                    }
                    let manifest_json = file_manifest.to_json_pretty()?;
                    let manifest_digest = store.put_blob(manifest_json.as_bytes())?;
                    let manifest_target = format!("files/{}/{}.json", pkg.id, pkg.version);
                    let mut manifest_hashes = BTreeMap::new();
                    manifest_hashes.insert("sha256".to_string(), manifest_digest);
                    targets.insert(
                        manifest_target,
                        TargetDescription {
                            length: manifest_json.len() as u64,
                            hashes: manifest_hashes,
                        },
                    );
                }
            }

            // Add an OCI descriptor for the package.
            let mut annotations = BTreeMap::new();
            annotations.insert("org.veyra.id".to_string(), pkg.id.clone());
            annotations.insert("org.veyra.version".to_string(), pkg.version.clone());
            store.add_descriptor(Descriptor {
                media_type: MEDIA_TYPE_PACKAGE.to_string(),
                digest: digest.clone(),
                size: pkg.bytes.len() as u64,
                annotations: Some(annotations),
            })?;

            let entry = catalog_entries
                .entry(pkg.id.clone())
                .or_insert_with(|| CatalogEntry {
                    id: pkg.id.clone(),
                    name: pkg.name.clone(),
                    summary: pkg.summary.clone(),
                    versions: Vec::new(),
                    architectures: pkg.architectures.clone(),
                    digest: Some(digest.clone()),
                    description: pkg.description.clone(),
                    categories: pkg.categories.clone(),
                    license: pkg.license.clone(),
                    homepage: pkg.homepage.clone(),
                    permissions: pkg.permissions.clone(),
                    execution: pkg.execution.clone(),
                    runtime: pkg.runtime.clone(),
                    size: Some(pkg.bytes.len() as u64),
                    icon: pkg.icon.clone(),
                    extra: Default::default(),
                });
            if !entry.versions.contains(&pkg.version) {
                entry.versions.push(pkg.version.clone());
            }
            entry.versions.sort();
            entry.digest = Some(digest);
            entry.size = Some(pkg.bytes.len() as u64);
            entry.description = pkg.description.clone();
            entry.categories = pkg.categories.clone();
            entry.license = pkg.license.clone();
            entry.homepage = pkg.homepage.clone();
            entry.permissions = pkg.permissions.clone();
            entry.execution = pkg.execution.clone();
            entry.runtime = pkg.runtime.clone();
            entry.icon = pkg.icon.clone();
        }

        // 2. Write repository.json.
        let repo_json = self.metadata.to_json_pretty()?;
        store.write_metadata("repository.json", repo_json.as_bytes())?;
        let repo_digest = store.put_blob(repo_json.as_bytes())?;
        store.add_descriptor(Descriptor {
            media_type: MEDIA_TYPE_REPOSITORY.to_string(),
            digest: repo_digest,
            size: repo_json.len() as u64,
            annotations: None,
        })?;

        // 3. Write catalog.json and per-application documents.
        let catalog = Catalog {
            schema: CATALOG_SCHEMA.to_string(),
            updated: now_rfc3339(),
            applications: catalog_entries.values().cloned().collect(),
            extra: Default::default(),
        };
        let catalog_json = catalog.to_json_pretty()?;
        store.write_metadata("catalog.json", catalog_json.as_bytes())?;
        let catalog_digest = store.put_blob(catalog_json.as_bytes())?;
        store.add_descriptor(Descriptor {
            media_type: MEDIA_TYPE_CATALOG.to_string(),
            digest: catalog_digest.clone(),
            size: catalog_json.len() as u64,
            annotations: None,
        })?;

        let mut catalog_hashes = BTreeMap::new();
        catalog_hashes.insert("sha256".to_string(), catalog_digest.clone());
        targets.insert(
            "catalog.json".to_string(),
            TargetDescription {
                length: catalog_json.len() as u64,
                hashes: catalog_hashes,
            },
        );

        for entry in catalog_entries.values() {
            let doc = crate::metadata::CatalogEntryDocument {
                schema: crate::metadata::CATALOG_ENTRY_SCHEMA.to_string(),
                entry: entry.clone(),
            };
            let doc_json = doc.to_json_pretty()?;
            let name = format!("applications/{}.json", entry.id);
            store.write_metadata(&name, doc_json.as_bytes())?;
            let digest = store.put_blob(doc_json.as_bytes())?;
            let mut hashes = BTreeMap::new();
            hashes.insert("sha256".to_string(), digest);
            targets.insert(
                name,
                TargetDescription {
                    length: doc_json.len() as u64,
                    hashes,
                },
            );
        }

        // 4. Write revocations.json if provided.
        if let Some(revocations) = &self.revocations {
            let json = serde_json::to_string_pretty(revocations)
                .map_err(|e| VeyraError::Other(e.to_string()))?;
            store.write_metadata("revocations.json", json.as_bytes())?;
            let digest = store.put_blob(json.as_bytes())?;
            let mut hashes = BTreeMap::new();
            hashes.insert("sha256".to_string(), digest);
            targets.insert(
                "revocations.json".to_string(),
                TargetDescription {
                    length: json.len() as u64,
                    hashes,
                },
            );
        }

        // 5. Build and sign TUF metadata.
        let mut keys = BTreeMap::new();
        let key = Key {
            keytype: "ed25519".to_string(),
            scheme: "ed25519".to_string(),
            keyval: crate::tuf::KeyVal {
                public: hex::encode(
                    self.signer
                        .public_key(&self.root_key_id)
                        .ok_or_else(|| VeyraError::Other("missing root key".to_string()))?,
                ),
            },
        };
        keys.insert(self.root_key_id.clone(), key);

        let mut roles = BTreeMap::new();
        for (name, key_id) in [
            ("root", &self.root_key_id),
            ("targets", &self.targets_key_id),
            ("snapshot", &self.snapshot_key_id),
            ("timestamp", &self.timestamp_key_id),
        ] {
            roles.insert(
                name.to_string(),
                Role {
                    keyids: vec![key_id.clone()],
                    threshold: 1,
                },
            );
        }

        let root = build_root(1, self.expires.clone(), keys, roles);
        let signed_root = self.signer.sign(&root, &[self.root_key_id.clone()])?;
        let root_bytes = serde_json::to_vec_pretty(&signed_root)
            .map_err(|e| VeyraError::Other(e.to_string()))?;
        store.write_tuf("root.json", &root_bytes)?;

        let targets_meta = build_targets(1, self.expires.clone(), targets);
        let signed_targets = self.signer.sign(&targets_meta, &[self.targets_key_id.clone()])?;
        let targets_bytes = serde_json::to_vec_pretty(&signed_targets)
            .map_err(|e| VeyraError::Other(e.to_string()))?;
        store.write_tuf("targets.json", &targets_bytes)?;

        let mut snapshot_meta_map = BTreeMap::new();
        snapshot_meta_map.insert("targets.json".to_string(), meta_file(1, &targets_bytes));
        let snapshot = build_snapshot(1, self.expires.clone(), snapshot_meta_map);
        let signed_snapshot = self.signer.sign(&snapshot, &[self.snapshot_key_id.clone()])?;
        let snapshot_bytes = serde_json::to_vec_pretty(&signed_snapshot)
            .map_err(|e| VeyraError::Other(e.to_string()))?;
        store.write_tuf("snapshot.json", &snapshot_bytes)?;

        let mut timestamp_meta_map = BTreeMap::new();
        timestamp_meta_map.insert("snapshot.json".to_string(), meta_file(1, &snapshot_bytes));
        let timestamp = build_timestamp(1, self.expires.clone(), timestamp_meta_map);
        let signed_timestamp = self.signer.sign(&timestamp, &[self.timestamp_key_id.clone()])?;
        let timestamp_bytes = serde_json::to_vec_pretty(&signed_timestamp)
            .map_err(|e| VeyraError::Other(e.to_string()))?;
        store.write_tuf("timestamp.json", &timestamp_bytes)?;

        Ok(self.root)
    }
}

/// Compute the SHA-256 of a package's bytes.
pub fn package_digest(bytes: &[u8]) -> String {
    sha256_bytes(bytes)
}

/// A convenience type alias for a signed targets document.
pub type SignedTargets = Signed<TargetsMetadata>;
/// A convenience type alias for a signed timestamp document.
pub type SignedTimestamp = Signed<TimestampMetadata>;

#[allow(dead_code)]
fn _unused(_: MetaFile) {}
