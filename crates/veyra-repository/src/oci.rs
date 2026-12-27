//! OCI Image Layout helpers (`repository.md` Section 3.2).
//!
//! A local repository uses the OCI Image Layout:
//!
//! ```text
//! repository/
//! ├── oci-layout
//! ├── index.json
//! ├── blobs/sha256/<digest>
//! └── veyra/metadata/{repository.json,catalog.json}
//! ```

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use veyra_core::error::{IoContext, Result, VeyraError};
use veyra_core::hash::sha256_bytes;

pub const OCI_LAYOUT_VERSION: &str = "1.0.0";
pub const MEDIA_TYPE_INDEX: &str = "application/vnd.oci.image.index.v1+json";
pub const MEDIA_TYPE_PACKAGE: &str = "application/vnd.veyra.package.v1+json";
pub const MEDIA_TYPE_LAYER: &str = "application/vnd.veyra.layer.tar+zstd";
pub const MEDIA_TYPE_MANIFEST: &str = "application/vnd.veyra.manifest.v1+json";
pub const MEDIA_TYPE_PERMISSIONS: &str = "application/vnd.veyra.permissions.v1+json";
pub const MEDIA_TYPE_REPOSITORY: &str = "application/vnd.veyra.repository.v1+json";
pub const MEDIA_TYPE_CATALOG: &str = "application/vnd.veyra.catalog.v1+json";
pub const MEDIA_TYPE_TARGETS: &str = "application/vnd.veyra.tuf.targets.v1+json";

/// `oci-layout` file content.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OciLayout {
    #[serde(rename = "imageLayoutVersion")]
    pub image_layout_version: String,
}

impl Default for OciLayout {
    fn default() -> Self {
        OciLayout {
            image_layout_version: OCI_LAYOUT_VERSION.to_string(),
        }
    }
}

/// A descriptor in `index.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Descriptor {
    #[serde(rename = "mediaType")]
    pub media_type: String,
    pub digest: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<BTreeMap<String, String>>,
}

/// `index.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Index {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(rename = "mediaType")]
    pub media_type: String,
    pub manifests: Vec<Descriptor>,
}

impl Default for Index {
    fn default() -> Self {
        Index {
            schema_version: 2,
            media_type: MEDIA_TYPE_INDEX.to_string(),
            manifests: Vec::new(),
        }
    }
}

/// A local OCI Image Layout repository.
#[derive(Debug, Clone)]
pub struct OciLayoutStore {
    root: PathBuf,
}

impl OciLayoutStore {
    pub fn new(root: PathBuf) -> Self {
        OciLayoutStore { root }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn blobs_dir(&self) -> PathBuf {
        self.root.join("blobs").join("sha256")
    }

    pub fn blob_path(&self, digest: &str) -> PathBuf {
        self.blobs_dir().join(digest)
    }

    pub fn metadata_dir(&self) -> PathBuf {
        self.root.join("veyra").join("metadata")
    }

    /// Initialize the layout directories and `oci-layout` file.
    pub fn init(&self) -> Result<()> {
        std::fs::create_dir_all(self.blobs_dir()).with_path(self.blobs_dir())?;
        std::fs::create_dir_all(self.metadata_dir()).with_path(self.metadata_dir())?;
        let layout_path = self.root.join("oci-layout");
        if !layout_path.is_file() {
            let layout = OciLayout::default();
            let json = serde_json::to_string_pretty(&layout)
                .map_err(|e| VeyraError::Other(e.to_string()))?;
            std::fs::write(&layout_path, json).with_path(&layout_path)?;
        }
        let index_path = self.root.join("index.json");
        if !index_path.is_file() {
            let index = Index::default();
            let json = serde_json::to_string_pretty(&index)
                .map_err(|e| VeyraError::Other(e.to_string()))?;
            std::fs::write(&index_path, json).with_path(&index_path)?;
        }
        Ok(())
    }

    /// Store a blob and return its digest.
    pub fn put_blob(&self, data: &[u8]) -> Result<String> {
        let digest = sha256_bytes(data);
        let path = self.blob_path(&digest);
        if path.is_file() {
            return Ok(digest);
        }
        std::fs::create_dir_all(self.blobs_dir()).with_path(self.blobs_dir())?;
        let tmp = self.blobs_dir().join(format!(".tmp-{digest}-{}", std::process::id()));
        std::fs::write(&tmp, data).with_path(&tmp)?;
        std::fs::rename(&tmp, &path).with_path(&path)?;
        Ok(digest)
    }

    /// Read a blob by digest.
    pub fn get_blob(&self, digest: &str) -> Result<Vec<u8>> {
        let path = self.blob_path(digest);
        std::fs::read(&path).with_path(&path)
    }

    pub fn has_blob(&self, digest: &str) -> bool {
        self.blob_path(digest).is_file()
    }

    /// Read `index.json`.
    pub fn read_index(&self) -> Result<Index> {
        let path = self.root.join("index.json");
        let bytes = std::fs::read(&path).with_path(&path)?;
        serde_json::from_slice(&bytes)
            .map_err(|e| VeyraError::Validation(format!("invalid index.json: {e}")))
    }

    /// Write `index.json`.
    pub fn write_index(&self, index: &Index) -> Result<()> {
        let path = self.root.join("index.json");
        let json = serde_json::to_string_pretty(index)
            .map_err(|e| VeyraError::Other(e.to_string()))?;
        std::fs::write(&path, json).with_path(&path)?;
        Ok(())
    }

    /// Add a descriptor to `index.json`, replacing an existing entry with the
    /// same digest.
    pub fn add_descriptor(&self, descriptor: Descriptor) -> Result<()> {
        let mut index = self.read_index()?;
        index
            .manifests
            .retain(|d| d.digest != descriptor.digest);
        index.manifests.push(descriptor);
        self.write_index(&index)
    }

    /// Write a metadata file under `veyra/metadata/`.
    pub fn write_metadata(&self, name: &str, data: &[u8]) -> Result<()> {
        let dir = self.metadata_dir();
        std::fs::create_dir_all(&dir).with_path(&dir)?;
        let path = dir.join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).with_path(parent)?;
        }
        std::fs::write(&path, data).with_path(&path)?;
        Ok(())
    }

    /// Read a metadata file under `veyra/metadata/`.
    pub fn read_metadata(&self, name: &str) -> Result<Vec<u8>> {
        let path = self.metadata_dir().join(name);
        std::fs::read(&path).with_path(&path)
    }

    /// Write a TUF metadata file under `veyra/tuf/`.
    pub fn write_tuf(&self, name: &str, data: &[u8]) -> Result<()> {
        let dir = self.root.join("veyra").join("tuf");
        std::fs::create_dir_all(&dir).with_path(&dir)?;
        let path = dir.join(name);
        std::fs::write(&path, data).with_path(&path)?;
        Ok(())
    }

    /// Read a TUF metadata file under `veyra/tuf/`.
    pub fn read_tuf(&self, name: &str) -> Result<Vec<u8>> {
        let path = self.root.join("veyra").join("tuf").join(name);
        std::fs::read(&path).with_path(&path)
    }

    /// List all blob digests.
    pub fn list_blobs(&self) -> Result<Vec<String>> {
        let dir = self.blobs_dir();
        if !dir.is_dir() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&dir).with_path(&dir)? {
            let entry = entry.with_path(&dir)?;
            if entry.file_type().with_path(entry.path())?.is_file() {
                if let Some(name) = entry.file_name().to_str() {
                    if !name.starts_with('.') {
                        out.push(name.to_string());
                    }
                }
            }
        }
        out.sort();
        Ok(out)
    }
}
