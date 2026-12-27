//! Repository metadata documents (`repository.md` Section 4 and 8).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use veyra_core::error::{Result, VeyraError};

pub const REPOSITORY_SCHEMA: &str = "org.veyra.repository.v1";
pub const CATALOG_SCHEMA: &str = "org.veyra.catalog.v1";
pub const CATALOG_ENTRY_SCHEMA: &str = "org.veyra.catalog-entry.v1";
pub const FEDERATION_SCHEMA: &str = "org.veyra.federation.v1";
pub const REVOCATIONS_SCHEMA: &str = "org.veyra.revocations.v1";

/// Repository type (`repository.md` Section 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RepositoryType {
    Official,
    Community,
    Private,
    Local,
}

impl RepositoryType {
    pub fn as_str(self) -> &'static str {
        match self {
            RepositoryType::Official => "official",
            RepositoryType::Community => "community",
            RepositoryType::Private => "private",
            RepositoryType::Local => "local",
        }
    }
}

/// TUF metadata location.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TufLocation {
    pub root: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mirrors: Vec<String>,
}

/// Federation discovery location.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederationLocation {
    pub discovery: String,
}

/// `repository.json` (`repository.md` Section 4.1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepositoryMetadata {
    pub schema: String,
    pub name: String,
    #[serde(rename = "type")]
    pub repo_type: RepositoryType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_priority: Option<BTreeMap<String, u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tuf: Option<TufLocation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub federation: Option<FederationLocation>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl RepositoryMetadata {
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let value = veyra_core::parse_json_no_duplicates(bytes)?;
        let meta: RepositoryMetadata = serde_json::from_value(value)
            .map_err(|e| VeyraError::Validation(format!("invalid repository.json: {e}")))?;
        meta.validate()?;
        Ok(meta)
    }

    pub fn to_json_pretty(&self) -> Result<String> {
        serde_json::to_string_pretty(self).map_err(VeyraError::from)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != REPOSITORY_SCHEMA {
            return Err(VeyraError::UnsupportedSchema(format!(
                "expected {REPOSITORY_SCHEMA}, got {}",
                self.schema
            )));
        }
        if self.name.is_empty() || self.name.len() > 64 {
            return Err(VeyraError::Validation(
                "repository name must be non-empty and at most 64 characters".to_string(),
            ));
        }
        if let Some(priority) = self.priority {
            if priority > 100 {
                return Err(VeyraError::Validation(
                    "priority must be between 0 and 100".to_string(),
                ));
            }
        }
        if let Some(app_priority) = &self.application_priority {
            for (id, priority) in app_priority {
                if *priority > 100 {
                    return Err(VeyraError::Validation(format!(
                        "application_priority.{id} must be between 0 and 100"
                    )));
                }
            }
        }
        if self.repo_type != RepositoryType::Local && self.tuf.is_none() {
            return Err(VeyraError::Validation(
                "remote repositories must declare a tuf object".to_string(),
            ));
        }
        Ok(())
    }

    /// Effective priority for an application (`repository.md` Section 4.3).
    pub fn priority_for(&self, app_id: &str) -> u8 {
        self.application_priority
            .as_ref()
            .and_then(|m| m.get(app_id).copied())
            .or(self.priority)
            .unwrap_or(50)
    }
}

/// A catalog entry (`repository.md` Section 4.2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogEntry {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    pub versions: Vec<String>,
    pub architectures: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    /// Longer description shown on application pages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Freedesktop categories.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub categories: Vec<String>,
    /// SPDX license expression.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    /// Project homepage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    /// Latest version's declared permissions, for display.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<serde_json::Value>,
    /// Latest version's execution modes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution: Option<serde_json::Value>,
    /// Latest version's Runtime requirement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<serde_json::Value>,
    /// Package size in bytes of the latest version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Icon path or URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// `catalog.json` (`repository.md` Section 4.2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Catalog {
    pub schema: String,
    pub updated: String,
    pub applications: Vec<CatalogEntry>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Catalog {
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let value = veyra_core::parse_json_no_duplicates(bytes)?;
        let catalog: Catalog = serde_json::from_value(value)
            .map_err(|e| VeyraError::Validation(format!("invalid catalog.json: {e}")))?;
        if catalog.schema != CATALOG_SCHEMA {
            return Err(VeyraError::UnsupportedSchema(format!(
                "expected {CATALOG_SCHEMA}, got {}",
                catalog.schema
            )));
        }
        Ok(catalog)
    }

    pub fn to_json_pretty(&self) -> Result<String> {
        serde_json::to_string_pretty(self).map_err(VeyraError::from)
    }

    pub fn find(&self, id: &str) -> Option<&CatalogEntry> {
        self.applications.iter().find(|e| e.id == id)
    }
}

/// A per-application catalog document (`repository.md` Section 4.2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogEntryDocument {
    pub schema: String,
    #[serde(flatten)]
    pub entry: CatalogEntry,
}

impl CatalogEntryDocument {
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let value = veyra_core::parse_json_no_duplicates(bytes)?;
        let doc: CatalogEntryDocument = serde_json::from_value(value)
            .map_err(|e| VeyraError::Validation(format!("invalid catalog entry: {e}")))?;
        if doc.schema != CATALOG_ENTRY_SCHEMA {
            return Err(VeyraError::UnsupportedSchema(format!(
                "expected {CATALOG_ENTRY_SCHEMA}, got {}",
                doc.schema
            )));
        }
        Ok(doc)
    }

    pub fn to_json_pretty(&self) -> Result<String> {
        serde_json::to_string_pretty(self).map_err(VeyraError::from)
    }
}

/// A federation member (`repository.md` Section 8.1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederationMember {
    pub name: String,
    pub url: String,
    pub tuf_root: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u8>,
}

/// Federation discovery document (`repository.md` Section 8.1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederationDocument {
    pub schema: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated: Option<String>,
    pub members: Vec<FederationMember>,
}

impl FederationDocument {
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let value = veyra_core::parse_json_no_duplicates(bytes)?;
        let doc: FederationDocument = serde_json::from_value(value)
            .map_err(|e| VeyraError::Validation(format!("invalid federation document: {e}")))?;
        if doc.schema != FEDERATION_SCHEMA {
            return Err(VeyraError::UnsupportedSchema(format!(
                "expected {FEDERATION_SCHEMA}, got {}",
                doc.schema
            )));
        }
        Ok(doc)
    }
}

/// A revoked package entry (`package-format.md` Section 8.4).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokedPackage {
    pub id: String,
    pub version: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
}

/// A revoked key entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokedKey {
    pub key_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
}

/// `revocations.json` (`package-format.md` Section 8.4).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevocationList {
    pub schema: String,
    pub updated: String,
    #[serde(default)]
    pub revoked_packages: Vec<RevokedPackage>,
    #[serde(default)]
    pub revoked_keys: Vec<RevokedKey>,
}

impl RevocationList {
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let value = veyra_core::parse_json_no_duplicates(bytes)?;
        let list: RevocationList = serde_json::from_value(value)
            .map_err(|e| VeyraError::Validation(format!("invalid revocations.json: {e}")))?;
        if list.schema != REVOCATIONS_SCHEMA {
            return Err(VeyraError::UnsupportedSchema(format!(
                "expected {REVOCATIONS_SCHEMA}, got {}",
                list.schema
            )));
        }
        Ok(list)
    }

    /// Returns true if `sha256` is revoked at `now`.
    pub fn is_package_revoked(&self, sha256: &str, now: time::OffsetDateTime) -> bool {
        self.revoked_packages.iter().any(|p| {
            p.sha256 == sha256 && revocation_active(p.not_before.as_deref(), now)
        })
    }

    /// Returns true if `key_id` is revoked at `now`.
    pub fn is_key_revoked(&self, key_id: &str, now: time::OffsetDateTime) -> bool {
        self.revoked_keys
            .iter()
            .any(|k| k.key_id == key_id && revocation_active(k.not_before.as_deref(), now))
    }
}

fn revocation_active(not_before: Option<&str>, now: time::OffsetDateTime) -> bool {
    match not_before {
        None => true,
        Some(ts) => veyra_core::time::parse_rfc3339(ts)
            .map(|t| now >= t)
            .unwrap_or(true),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repository_metadata_parses() {
        let json = r#"{
  "schema": "org.veyra.repository.v1",
  "name": "example",
  "type": "community",
  "priority": 60,
  "application_priority": { "org.example.Editor": 80 },
  "tuf": { "root": "https://example.org/tuf/root.json" }
}"#;
        let meta = RepositoryMetadata::from_json(json.as_bytes()).unwrap();
        assert_eq!(meta.name, "example");
        assert_eq!(meta.priority_for("org.example.Editor"), 80);
        assert_eq!(meta.priority_for("org.example.Other"), 60);
    }

    #[test]
    fn remote_repository_requires_tuf() {
        let json = r#"{
  "schema": "org.veyra.repository.v1",
  "name": "example",
  "type": "community"
}"#;
        assert!(RepositoryMetadata::from_json(json.as_bytes()).is_err());
    }

    #[test]
    fn catalog_parses() {
        let json = r#"{
  "schema": "org.veyra.catalog.v1",
  "updated": "2026-12-27T00:00:00Z",
  "applications": [
    { "id": "org.example.Editor", "name": "Editor", "versions": ["1.0.0"], "architectures": ["x86_64"] }
  ]
}"#;
        let catalog = Catalog::from_json(json.as_bytes()).unwrap();
        assert!(catalog.find("org.example.Editor").is_some());
    }

    #[test]
    fn revocation_staged() {
        let json = r#"{
  "schema": "org.veyra.revocations.v1",
  "updated": "2026-12-27T00:00:00Z",
  "revoked_packages": [
    { "id": "org.example.Editor", "version": "1.0.0", "sha256": "abc", "not_before": "2099-01-01T00:00:00Z" }
  ]
}"#;
        let list = RevocationList::from_json(json.as_bytes()).unwrap();
        let now = time::OffsetDateTime::now_utc();
        assert!(!list.is_package_revoked("abc", now));
        let future = now + time::Duration::days(365 * 100);
        assert!(list.is_package_revoked("abc", future));
    }
}
