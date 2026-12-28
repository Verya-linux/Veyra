//! Content-addressed storage, deployments, atomic switching, and garbage collection.
//!
//! Implements the storage model from `docs/architecture/architecture.md` Section 7
//! and `docs/specification/package-format.md` Section 10.

pub mod store;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use veyra_core::error::{Result, VeyraError};
use veyra_core::Scope;

pub use store::{
    ContentStore, Deployment, DeploymentFile, FileManifestInstall, FilesIndex, InstalledApp,
};

/// Storage root for a scope.
#[derive(Debug, Clone)]
pub struct Storage {
    pub scope: Scope,
    root_override: Option<std::path::PathBuf>,
}

impl Storage {
    pub fn new(scope: Scope) -> Self {
        Storage {
            scope,
            root_override: None,
        }
    }

    /// Create a storage view rooted at an explicit directory.
    pub fn with_root(root: std::path::PathBuf) -> Self {
        Storage {
            scope: Scope::User,
            root_override: Some(root),
        }
    }

    pub fn root(&self) -> std::path::PathBuf {
        self.root_override
            .clone()
            .unwrap_or_else(|| self.scope.root())
    }

    pub fn objects_dir(&self) -> std::path::PathBuf {
        self.root().join("objects").join("sha256")
    }

    pub fn applications_dir(&self) -> std::path::PathBuf {
        self.root().join("applications")
    }

    pub fn runtimes_dir(&self) -> std::path::PathBuf {
        self.root().join("runtimes")
    }

    pub fn state_dir(&self) -> std::path::PathBuf {
        self.root().join("state")
    }

    /// Ensure the base directories exist.
    pub fn init(&self) -> Result<()> {
        for dir in [
            self.objects_dir(),
            self.applications_dir(),
            self.runtimes_dir(),
            self.state_dir(),
        ] {
            std::fs::create_dir_all(&dir).map_err(|source| VeyraError::Io {
                path: dir.clone(),
                source,
            })?;
        }
        Ok(())
    }
}

/// A reference to an installed application version.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledRef {
    pub id: String,
    pub version: String,
    pub deployment: String,
}

/// Summary of an installed application.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledSummary {
    pub id: String,
    pub name: String,
    pub version: String,
    pub kind: String,
    pub architectures: Vec<String>,
    pub current: Option<String>,
    pub deployments: Vec<String>,
}

/// Metadata stored in a deployment (`manifest.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeploymentManifest {
    pub schema: String,
    pub id: String,
    pub version: String,
    pub kind: String,
    pub architectures: Vec<String>,
    pub installed_at: String,
    pub package_sha256: String,
    pub layers: Vec<DeploymentLayer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<DeploymentRuntime>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeploymentLayer {
    pub name: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeploymentRuntime {
    pub id: String,
    pub version: String,
    pub mode: String,
}
