//! Per-package file manifests for differential updates.
//!
//! A repository publishes, for each package version, a signed file manifest
//! (`files/<id>/<version>.json`) that lists every file's content digest, mode,
//! and size. A client that already has some of those content objects in its
//! local content store only fetches the missing ones.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use veyra_core::error::{Result, VeyraError};
use veyra_manifest::ApplicationManifest;
use veyra_package::{ExtractedContent, Package};

pub const FILE_MANIFEST_SCHEMA: &str = "org.veyra.package-files.v1";

/// One file entry in a package file manifest.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileEntry {
    pub sha256: String,
    pub mode: String,
    pub size: u64,
}

/// The file manifest for one package version.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageFileManifest {
    pub schema: String,
    pub id: String,
    pub version: String,
    pub kind: String,
    pub architectures: Vec<String>,
    /// SHA-256 of the full package file, for reference.
    pub package_sha256: String,
    /// The application manifest, so the client can install without the full
    /// package archive.
    pub manifest: ApplicationManifest,
    pub files: BTreeMap<String, FileEntry>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub symlinks: BTreeMap<String, String>,
}

impl PackageFileManifest {
    /// Build a file manifest from a parsed package and its extracted content.
    pub fn from_package(
        package: &Package,
        content: &ExtractedContent,
        package_sha256: &str,
    ) -> Self {
        let mut files = BTreeMap::new();
        for (path, data) in &content.files {
            let mode = content.modes.get(path).copied().unwrap_or(0o644);
            files.insert(
                path.clone(),
                FileEntry {
                    sha256: veyra_core::hash::sha256_bytes(data),
                    mode: format!("{mode:04o}"),
                    size: data.len() as u64,
                },
            );
        }
        PackageFileManifest {
            schema: FILE_MANIFEST_SCHEMA.to_string(),
            id: package.descriptor.id.clone(),
            version: package.descriptor.version.clone(),
            kind: match package.descriptor.kind {
                veyra_package::PackageKind::Portable => "portable".to_string(),
                veyra_package::PackageKind::Installable => "installable".to_string(),
            },
            architectures: package.descriptor.architecture.clone(),
            package_sha256: package_sha256.to_string(),
            manifest: package.manifest.clone(),
            files,
            symlinks: content.symlinks.clone(),
        }
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let value = veyra_core::parse_json_no_duplicates(bytes)?;
        let manifest: PackageFileManifest = serde_json::from_value(value)
            .map_err(|e| VeyraError::Validation(format!("invalid file manifest: {e}")))?;
        if manifest.schema != FILE_MANIFEST_SCHEMA {
            return Err(VeyraError::UnsupportedSchema(format!(
                "expected {FILE_MANIFEST_SCHEMA}, got {}",
                manifest.schema
            )));
        }
        Ok(manifest)
    }

    pub fn to_json_pretty(&self) -> Result<String> {
        serde_json::to_string_pretty(self).map_err(VeyraError::from)
    }

    /// All distinct content digests referenced by this manifest.
    pub fn digests(&self) -> Vec<String> {
        let mut out: Vec<String> = self.files.values().map(|f| f.sha256.clone()).collect();
        out.sort();
        out.dedup();
        out
    }
}
