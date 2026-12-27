//! Container descriptor (`vapp.json`) and checksum manifest (`checksums/sha256.json`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use veyra_core::error::{Result, VeyraError};

pub const PACKAGE_SCHEMA: &str = "org.veyra.package.v1";
pub const CHECKSUMS_SCHEMA: &str = "org.veyra.checksums.v1";
pub const LAYER_MEDIA_TYPE: &str = "application/vnd.veyra.layer.tar+zstd";

/// Package kind (`package-format.md` Section 4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PackageKind {
    Portable,
    Installable,
}

impl PackageKind {
    pub fn extension(self) -> &'static str {
        match self {
            PackageKind::Portable => "vapp",
            PackageKind::Installable => "vapply",
        }
    }

    pub fn from_extension(ext: &str) -> Option<Self> {
        match ext {
            "vapp" => Some(PackageKind::Portable),
            "vapply" => Some(PackageKind::Installable),
            _ => None,
        }
    }
}

/// A layer entry in `vapp.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LayerEntry {
    pub name: String,
    pub path: String,
    pub media_type: String,
    pub sha256: String,
    pub size: u64,
}

/// Optional build metadata (`package-format.md` Section 4.4).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BuildMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builder: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub built_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zstd_level: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reproducible: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Optional signature validity window (`package-format.md` Section 8.4).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Validity {
    pub not_before: String,
    pub not_after: String,
}

/// The container descriptor (`vapp.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageDescriptor {
    pub schema: String,
    pub kind: PackageKind,
    pub id: String,
    pub version: String,
    pub architecture: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<BuildMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validity: Option<Validity>,
    pub layers: Vec<LayerEntry>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl PackageDescriptor {
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let value = veyra_core::parse_json_no_duplicates(bytes)?;
        let descriptor: PackageDescriptor = serde_json::from_value(value)
            .map_err(|e| VeyraError::Validation(format!("invalid vapp.json: {e}")))?;
        descriptor.validate()?;
        Ok(descriptor)
    }

    pub fn to_json_pretty(&self) -> Result<String> {
        serde_json::to_string_pretty(self).map_err(VeyraError::from)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != PACKAGE_SCHEMA {
            return Err(VeyraError::UnsupportedSchema(format!(
                "expected {PACKAGE_SCHEMA}, got {}",
                self.schema
            )));
        }
        if !veyra_core::id::is_valid_reverse_dns(&self.id) {
            return Err(VeyraError::Validation(format!(
                "id '{}' is not a valid reverse-DNS identifier",
                self.id
            )));
        }
        semver::Version::parse(&self.version).map_err(|e| {
            VeyraError::Validation(format!("version '{}' is not SemVer: {e}", self.version))
        })?;
        if self.architecture.is_empty() {
            return Err(VeyraError::Validation(
                "architecture must contain at least one identifier".to_string(),
            ));
        }
        for arch in &self.architecture {
            if !veyra_core::id::is_valid_architecture(arch) {
                return Err(VeyraError::Validation(format!(
                    "unknown architecture identifier '{arch}'"
                )));
            }
        }
        if self.layers.is_empty() {
            return Err(VeyraError::Validation(
                "layers must contain at least one entry".to_string(),
            ));
        }
        let mut names = std::collections::HashSet::new();
        for layer in &self.layers {
            if !names.insert(layer.name.as_str()) {
                return Err(VeyraError::Validation(format!(
                    "duplicate layer name '{}'",
                    layer.name
                )));
            }
            if layer.media_type != LAYER_MEDIA_TYPE {
                return Err(VeyraError::Validation(format!(
                    "unsupported layer media type '{}'",
                    layer.media_type
                )));
            }
            if layer.sha256.len() != 64
                || !layer.sha256.chars().all(|c| c.is_ascii_hexdigit())
                || layer.sha256.chars().any(|c| c.is_ascii_uppercase())
            {
                return Err(VeyraError::Validation(format!(
                    "layer '{}' sha256 must be lowercase hex",
                    layer.name
                )));
            }
            crate::archive::validate_relative_path(&layer.path)?;
        }
        if let Some(validity) = &self.validity {
            veyra_core::time::within_window(
                time::OffsetDateTime::now_utc(),
                &validity.not_before,
                &validity.not_after,
            )?;
        }
        Ok(())
    }
}

/// The checksum manifest (`checksums/sha256.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChecksumManifest {
    pub schema: String,
    pub algorithm: String,
    pub files: BTreeMap<String, String>,
}

impl ChecksumManifest {
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let value = veyra_core::parse_json_no_duplicates(bytes)?;
        let manifest: ChecksumManifest = serde_json::from_value(value)
            .map_err(|e| VeyraError::Validation(format!("invalid checksums/sha256.json: {e}")))?;
        if manifest.schema != CHECKSUMS_SCHEMA {
            return Err(VeyraError::UnsupportedSchema(format!(
                "expected {CHECKSUMS_SCHEMA}, got {}",
                manifest.schema
            )));
        }
        if manifest.algorithm != "sha256" {
            return Err(VeyraError::Validation(format!(
                "unsupported checksum algorithm '{}'",
                manifest.algorithm
            )));
        }
        Ok(manifest)
    }

    pub fn to_json_pretty(&self) -> Result<String> {
        serde_json::to_string_pretty(self).map_err(VeyraError::from)
    }
}
