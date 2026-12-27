//! Client-side repository configuration and trust anchors.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use veyra_core::error::{IoContext, Result, VeyraError};
use veyra_core::time::now_rfc3339;
use veyra_core::Scope;

use crate::metadata::RepositoryMetadata;

/// A configured repository.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepositoryConfig {
    pub name: String,
    /// Base URL (remote) or directory path (local).
    pub location: String,
    /// `local` or `remote`.
    pub kind: String,
    /// Repository metadata as fetched at add/refresh time.
    pub metadata: RepositoryMetadata,
    /// Confirmed TUF root key fingerprint (hex of the root key ID).
    pub root_key_id: String,
    /// User priority override (`repository.md` Section 4.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority_override: Option<u8>,
    /// Trusted TUF metadata versions for rollback protection.
    #[serde(default)]
    pub trusted_versions: BTreeMap<String, u64>,
    pub added_at: String,
    pub refreshed_at: Option<String>,
}

impl RepositoryConfig {
    /// Effective priority for an application, applying the user override first.
    pub fn priority_for(&self, app_id: &str) -> u8 {
        if let Some(override_priority) = self.priority_override {
            return override_priority;
        }
        self.metadata.priority_for(app_id)
    }
}

/// The set of configured repositories in a scope.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RepositoryConfigFile {
    pub schema: String,
    pub repositories: Vec<RepositoryConfig>,
}

impl RepositoryConfigFile {
    pub fn new() -> Self {
        RepositoryConfigFile {
            schema: "org.veyra.repositories.v1".to_string(),
            repositories: Vec::new(),
        }
    }

    pub fn find(&self, name: &str) -> Option<&RepositoryConfig> {
        self.repositories.iter().find(|r| r.name == name)
    }

    pub fn find_mut(&mut self, name: &str) -> Option<&mut RepositoryConfig> {
        self.repositories.iter_mut().find(|r| r.name == name)
    }
}

/// Load and save repository configuration in a scope.
#[derive(Debug, Clone)]
pub struct RepositoryConfigStore {
    path: PathBuf,
}

impl RepositoryConfigStore {
    pub fn new(scope: Scope) -> Self {
        RepositoryConfigStore {
            path: scope.repositories_dir().join("repositories.json"),
        }
    }

    pub fn with_root(root: PathBuf) -> Self {
        RepositoryConfigStore {
            path: root.join("repositories").join("repositories.json"),
        }
    }

    pub fn path(&self) -> &PathBuf {
        &self.path
    }

    pub fn load(&self) -> Result<RepositoryConfigFile> {
        if !self.path.is_file() {
            return Ok(RepositoryConfigFile::new());
        }
        let bytes = std::fs::read(&self.path).with_path(&self.path)?;
        serde_json::from_slice(&bytes)
            .map_err(|e| VeyraError::Validation(format!("invalid repositories.json: {e}")))
    }

    pub fn save(&self, config: &RepositoryConfigFile) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).with_path(parent)?;
        }
        let json = serde_json::to_string_pretty(config)
            .map_err(|e| VeyraError::Other(e.to_string()))?;
        std::fs::write(&self.path, json).with_path(&self.path)?;
        Ok(())
    }

    /// Add a repository, failing if the name already exists.
    pub fn add(&self, config: RepositoryConfig) -> Result<()> {
        let mut file = self.load()?;
        if file.find(&config.name).is_some() {
            return Err(VeyraError::Validation(format!(
                "repository '{}' already exists",
                config.name
            )));
        }
        file.repositories.push(config);
        self.save(&file)
    }

    /// Remove a repository by name.
    pub fn remove(&self, name: &str) -> Result<RepositoryConfig> {
        let mut file = self.load()?;
        let idx = file
            .repositories
            .iter()
            .position(|r| r.name == name)
            .ok_or_else(|| {
                VeyraError::Validation(format!("repository '{name}' is not configured"))
            })?;
        let removed = file.repositories.remove(idx);
        self.save(&file)?;
        Ok(removed)
    }

    /// Update a repository entry.
    pub fn update(&self, config: RepositoryConfig) -> Result<()> {
        let mut file = self.load()?;
        let entry = file.find_mut(&config.name).ok_or_else(|| {
            VeyraError::Validation(format!("repository '{}' is not configured", config.name))
        })?;
        *entry = config;
        self.save(&file)
    }

    /// Record a refreshed timestamp.
    pub fn mark_refreshed(&self, name: &str) -> Result<()> {
        let mut file = self.load()?;
        let entry = file.find_mut(name).ok_or_else(|| {
            VeyraError::Validation(format!("repository '{name}' is not configured"))
        })?;
        entry.refreshed_at = Some(now_rfc3339());
        self.save(&file)
    }
}
