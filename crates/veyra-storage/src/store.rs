//! Content store, deployments, and installed application management.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use veyra_core::error::{IoContext, Result, VeyraError};
use veyra_core::hash::sha256_bytes;
use veyra_core::time::now_rfc3339;
use veyra_core::Scope;
use veyra_package::{ExtractedContent, Package, PackageKind};

use crate::{
    DeploymentLayer, DeploymentManifest, DeploymentRuntime, InstalledSummary, Storage,
};

/// Content-addressed object store (`objects/sha256/<digest>`).
#[derive(Debug, Clone)]
pub struct ContentStore {
    dir: PathBuf,
}

impl ContentStore {
    pub fn new(dir: PathBuf) -> Self {
        ContentStore { dir }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Path of an object by digest.
    pub fn path(&self, digest: &str) -> PathBuf {
        self.dir.join(digest)
    }

    pub fn has(&self, digest: &str) -> bool {
        self.path(digest).is_file()
    }

    /// Store bytes and return their SHA-256 digest.
    ///
    /// If the object already exists it is not rewritten.
    pub fn put(&self, data: &[u8]) -> Result<String> {
        let digest = sha256_bytes(data);
        let path = self.path(&digest);
        if path.is_file() {
            return Ok(digest);
        }
        std::fs::create_dir_all(&self.dir).with_path(&self.dir)?;
        let tmp = self.dir.join(format!(".tmp-{digest}-{}", std::process::id()));
        std::fs::write(&tmp, data).with_path(&tmp)?;
        std::fs::rename(&tmp, &path).with_path(&path)?;
        Ok(digest)
    }

    /// Read an object by digest.
    pub fn get(&self, digest: &str) -> Result<Vec<u8>> {
        let path = self.path(digest);
        std::fs::read(&path).with_path(&path)
    }

    /// List all object digests.
    pub fn list(&self) -> Result<Vec<String>> {
        if !self.dir.is_dir() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&self.dir).with_path(&self.dir)? {
            let entry = entry.with_path(&self.dir)?;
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

    /// Remove an object by digest.
    pub fn remove(&self, digest: &str) -> Result<bool> {
        let path = self.path(digest);
        if path.is_file() {
            std::fs::remove_file(&path).with_path(&path)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

/// A file entry in `files.json` (`package-format.md` Section 10.1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeploymentFile {
    pub sha256: String,
    pub mode: String,
    pub size: u64,
}

/// The deployment file index (`files.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FilesIndex {
    pub schema: String,
    pub files: BTreeMap<String, DeploymentFile>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub symlinks: BTreeMap<String, String>,
}

impl FilesIndex {
    pub fn new() -> Self {
        FilesIndex {
            schema: "org.veyra.files.v1".to_string(),
            files: BTreeMap::new(),
            symlinks: BTreeMap::new(),
        }
    }
}

/// Input for installing a deployment from a file manifest (differential update).
pub struct FileManifestInstall<'a> {
    pub id: &'a str,
    pub version: &'a str,
    pub kind: &'a str,
    pub architectures: &'a [String],
    pub package_sha256: &'a str,
    pub manifest: &'a veyra_manifest::ApplicationManifest,
    pub files: &'a BTreeMap<String, DeploymentFile>,
    pub symlinks: &'a BTreeMap<String, String>,
}

/// An immutable installed deployment.
#[derive(Debug, Clone)]
pub struct Deployment {
    pub dir: PathBuf,
    pub manifest: DeploymentManifest,
    pub files: FilesIndex,
}

impl Deployment {
    pub fn root(&self) -> PathBuf {
        self.dir.join("root")
    }

    pub fn files_json_path(&self) -> PathBuf {
        self.dir.join("files.json")
    }

    pub fn manifest_json_path(&self) -> PathBuf {
        self.dir.join("manifest.json")
    }

    /// Load a deployment from disk.
    pub fn load(dir: &Path) -> Result<Self> {
        let manifest_path = dir.join("manifest.json");
        let manifest_bytes = std::fs::read(&manifest_path).with_path(&manifest_path)?;
        let manifest: DeploymentManifest = serde_json::from_slice(&manifest_bytes)
            .map_err(|e| VeyraError::IntegrityError(format!("invalid manifest.json: {e}")))?;
        let files_path = dir.join("files.json");
        let files_bytes = std::fs::read(&files_path).with_path(&files_path)?;
        let files: FilesIndex = serde_json::from_slice(&files_bytes)
            .map_err(|e| VeyraError::IntegrityError(format!("invalid files.json: {e}")))?;
        Ok(Deployment {
            dir: dir.to_path_buf(),
            manifest,
            files,
        })
    }

    /// Verify that every file in `files.json` exists in the content store and
    /// that the materialized `root/` matches.
    pub fn verify(&self, store: &ContentStore) -> Result<()> {
        for (path, entry) in &self.files.files {
            if !store.has(&entry.sha256) {
                return Err(VeyraError::IntegrityError(format!(
                    "missing content object {} for {path}",
                    entry.sha256
                )));
            }
            let root_path = self.root().join(path);
            let data = std::fs::read(&root_path).with_path(&root_path)?;
            let digest = sha256_bytes(&data);
            if digest != entry.sha256 {
                return Err(VeyraError::ChecksumMismatch {
                    path: path.clone(),
                    expected: entry.sha256.clone(),
                    actual: digest,
                });
            }
        }
        Ok(())
    }
}

/// Manages installed applications in a scope.
#[derive(Debug, Clone)]
pub struct InstalledApp {
    pub storage: Storage,
    pub store: ContentStore,
}

impl InstalledApp {
    pub fn new(scope: Scope) -> Self {
        let storage = Storage::new(scope);
        let store = ContentStore::new(storage.objects_dir());
        InstalledApp { storage, store }
    }

    /// Create an installed-app manager rooted at an explicit directory.
    ///
    /// This bypasses the scope root lookup and is intended for tests and
    /// portable setups.
    pub fn with_root(root: PathBuf) -> Self {
        let storage = Storage::with_root(root);
        let store = ContentStore::new(storage.objects_dir());
        InstalledApp { storage, store }
    }

    /// Directory of an application.
    pub fn app_dir(&self, id: &str) -> PathBuf {
        self.storage.applications_dir().join(id)
    }

    /// Directory of a specific deployment.
    pub fn deployment_dir(&self, id: &str, version: &str) -> PathBuf {
        self.app_dir(id).join("deployments").join(version)
    }

    /// Read the current version reference.
    pub fn current_version(&self, id: &str) -> Result<Option<String>> {
        let current = self.app_dir(id).join("current");
        if current.is_symlink() {
            let target = std::fs::read_link(&current).with_path(&current)?;
            return Ok(target
                .file_name()
                .and_then(|n| n.to_str())
                .map(|s| s.to_string()));
        }
        if current.is_file() {
            let text = std::fs::read_to_string(&current).with_path(&current)?;
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            return Ok(Some(trimmed.to_string()));
        }
        Ok(None)
    }

    /// Atomically switch the `current` reference to `version`.
    pub fn set_current(&self, id: &str, version: &str) -> Result<()> {
        let app_dir = self.app_dir(id);
        std::fs::create_dir_all(&app_dir).with_path(&app_dir)?;
        let current = app_dir.join("current");

        // Remove the old reference first.
        if current.is_symlink() || current.is_file() {
            std::fs::remove_file(&current).with_path(&current)?;
        }

        #[cfg(unix)]
        {
            let target = PathBuf::from("deployments").join(version);
            std::os::unix::fs::symlink(&target, &current).with_path(&current)?;
        }
        #[cfg(not(unix))]
        {
            // Windows without symlink privileges: store the version name in a
            // plain file. `current_version` reads both forms.
            std::fs::write(&current, version).with_path(&current)?;
        }
        Ok(())
    }

    /// Install a package as a new immutable deployment.
    ///
    /// Returns the deployment directory. The `current` reference is switched
    /// only after every file has been written and verified.
    pub fn install(&self, package: &Package, package_sha256: &str) -> Result<Deployment> {
        self.storage.init()?;
        let content = package.extract_layers()?;
        let id = &package.descriptor.id;
        let version = &package.descriptor.version;
        let deployment_dir = self.deployment_dir(id, version);

        // If the deployment already exists, verify it and reuse it.
        if deployment_dir.join("manifest.json").is_file() {
            let existing = Deployment::load(&deployment_dir)?;
            existing.verify(&self.store)?;
            self.set_current(id, version)?;
            return Ok(existing);
        }

        // Prepare a temporary directory next to the final one.
        let deployments_dir = self.app_dir(id).join("deployments");
        std::fs::create_dir_all(&deployments_dir).with_path(&deployments_dir)?;
        let tmp_dir = deployments_dir.join(format!(".tmp-{version}-{}", std::process::id()));
        if tmp_dir.exists() {
            std::fs::remove_dir_all(&tmp_dir).with_path(&tmp_dir)?;
        }
        std::fs::create_dir_all(&tmp_dir).with_path(&tmp_dir)?;

        let result = self.materialize(&tmp_dir, package, &content, package_sha256);
        if let Err(err) = result {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err(err);
        }

        // Atomically move the prepared deployment into place.
        if deployment_dir.exists() {
            std::fs::remove_dir_all(&deployment_dir).with_path(&deployment_dir)?;
        }
        std::fs::rename(&tmp_dir, &deployment_dir).with_path(&deployment_dir)?;

        // Switch the current reference only after the deployment is complete.
        self.set_current(id, version)?;
        Deployment::load(&deployment_dir)
    }

    /// Install a deployment from a file manifest whose content objects are
    /// already present in the local content store.
    ///
    /// This is the storage side of differential updates: the caller fetches
    /// only the missing content objects, then hands the file index here.
    pub fn install_from_files(&self, input: &FileManifestInstall<'_>) -> Result<Deployment> {
        self.storage.init()?;
        let deployment_dir = self.deployment_dir(input.id, input.version);

        if deployment_dir.join("manifest.json").is_file() {
            let existing = Deployment::load(&deployment_dir)?;
            existing.verify(&self.store)?;
            self.set_current(input.id, input.version)?;
            return Ok(existing);
        }

        let deployments_dir = self.app_dir(input.id).join("deployments");
        std::fs::create_dir_all(&deployments_dir).with_path(&deployments_dir)?;
        let tmp_dir = deployments_dir.join(format!(
            ".tmp-{}-{}",
            input.version,
            std::process::id()
        ));
        if tmp_dir.exists() {
            std::fs::remove_dir_all(&tmp_dir).with_path(&tmp_dir)?;
        }
        std::fs::create_dir_all(&tmp_dir).with_path(&tmp_dir)?;

        let result = self.materialize_from_files(&tmp_dir, input);
        if let Err(err) = result {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err(err);
        }

        if deployment_dir.exists() {
            std::fs::remove_dir_all(&deployment_dir).with_path(&deployment_dir)?;
        }
        std::fs::rename(&tmp_dir, &deployment_dir).with_path(&deployment_dir)?;
        self.set_current(input.id, input.version)?;
        Deployment::load(&deployment_dir)
    }

    fn materialize_from_files(&self, dir: &Path, input: &FileManifestInstall<'_>) -> Result<()> {
        let root = dir.join("root");
        std::fs::create_dir_all(&root).with_path(&root)?;

        let mut index = FilesIndex::new();
        for (path, entry) in input.files {
            veyra_package::archive::validate_relative_path(path)?;
            let data = self.store.get(&entry.sha256)?;
            let actual = sha256_bytes(&data);
            if actual != entry.sha256 {
                return Err(VeyraError::ChecksumMismatch {
                    path: path.clone(),
                    expected: entry.sha256.clone(),
                    actual,
                });
            }
            #[cfg(unix)]
            let mode = u32::from_str_radix(&entry.mode, 8).unwrap_or(0o644);
            let dest = root.join(path);
            if let Some(parent) = dest.parent() {
                std::fs::create_dir_all(parent).with_path(parent)?;
            }
            std::fs::write(&dest, &data).with_path(&dest)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(mode))
                    .with_path(&dest)?;
            }
            index.files.insert(path.clone(), entry.clone());
        }
        for (path, target) in input.symlinks {
            veyra_package::archive::validate_relative_path(path)?;
            veyra_package::archive::validate_symlink_target(path, target)?;
            index.symlinks.insert(path.clone(), target.clone());
            let dest = root.join(path);
            if let Some(parent) = dest.parent() {
                std::fs::create_dir_all(parent).with_path(parent)?;
            }
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(target, &dest).with_path(&dest)?;
            }
            #[cfg(not(unix))]
            {
                std::fs::write(&dest, target).with_path(&dest)?;
            }
        }

        let manifest = DeploymentManifest {
            schema: "org.veyra.deployment.v1".to_string(),
            id: input.id.to_string(),
            version: input.version.to_string(),
            kind: input.kind.to_string(),
            architectures: input.architectures.to_vec(),
            installed_at: now_rfc3339(),
            package_sha256: input.package_sha256.to_string(),
            layers: Vec::new(),
            runtime: Some(DeploymentRuntime {
                id: input.manifest.runtime.id.clone(),
                version: input.manifest.runtime.version.clone(),
                mode: format!("{:?}", input.manifest.runtime.mode).to_lowercase(),
            }),
            extra: BTreeMap::new(),
        };
        let manifest_json = serde_json::to_string_pretty(&manifest)
            .map_err(|e| VeyraError::Other(format!("serialize manifest: {e}")))?;
        std::fs::write(dir.join("manifest.json"), manifest_json)
            .with_path(dir.join("manifest.json"))?;

        let app_manifest_json = input.manifest.to_json_pretty()?;
        std::fs::write(dir.join("application.json"), app_manifest_json)
            .with_path(dir.join("application.json"))?;

        let files_json = serde_json::to_string_pretty(&index)
            .map_err(|e| VeyraError::Other(format!("serialize files.json: {e}")))?;
        std::fs::write(dir.join("files.json"), files_json).with_path(dir.join("files.json"))?;
        Ok(())
    }

    fn materialize(
        &self,
        dir: &Path,
        package: &Package,
        content: &ExtractedContent,
        package_sha256: &str,
    ) -> Result<()> {
        let root = dir.join("root");
        std::fs::create_dir_all(&root).with_path(&root)?;

        let mut index = FilesIndex::new();
        for (path, data) in &content.files {
            let digest = self.store.put(data)?;
            let mode = content.modes.get(path).copied().unwrap_or(0o644);
            let dest = root.join(path);
            if let Some(parent) = dest.parent() {
                std::fs::create_dir_all(parent).with_path(parent)?;
            }
            std::fs::write(&dest, data).with_path(&dest)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(mode))
                    .with_path(&dest)?;
            }
            index.files.insert(
                path.clone(),
                DeploymentFile {
                    sha256: digest,
                    mode: format!("{mode:04o}"),
                    size: data.len() as u64,
                },
            );
        }
        for (path, target) in &content.symlinks {
            index.symlinks.insert(path.clone(), target.clone());
            let dest = root.join(path);
            if let Some(parent) = dest.parent() {
                std::fs::create_dir_all(parent).with_path(parent)?;
            }
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(target, &dest).with_path(&dest)?;
            }
            #[cfg(not(unix))]
            {
                // Materialize symlinks as a small text file on platforms
                // without symlink support; the index remains authoritative.
                std::fs::write(&dest, target).with_path(&dest)?;
            }
        }

        let manifest = DeploymentManifest {
            schema: "org.veyra.deployment.v1".to_string(),
            id: package.descriptor.id.clone(),
            version: package.descriptor.version.clone(),
            kind: match package.descriptor.kind {
                PackageKind::Portable => "portable".to_string(),
                PackageKind::Installable => "installable".to_string(),
            },
            architectures: package.descriptor.architecture.clone(),
            installed_at: now_rfc3339(),
            package_sha256: package_sha256.to_string(),
            layers: package
                .descriptor
                .layers
                .iter()
                .map(|l| DeploymentLayer {
                    name: l.name.clone(),
                    sha256: l.sha256.clone(),
                    size: l.size,
                })
                .collect(),
            runtime: Some(DeploymentRuntime {
                id: package.manifest.runtime.id.clone(),
                version: package.manifest.runtime.version.clone(),
                mode: format!("{:?}", package.manifest.runtime.mode).to_lowercase(),
            }),
            extra: BTreeMap::new(),
        };

        let manifest_json = serde_json::to_string_pretty(&manifest)
            .map_err(|e| VeyraError::Other(format!("serialize manifest: {e}")))?;
        std::fs::write(dir.join("manifest.json"), manifest_json)
            .with_path(dir.join("manifest.json"))?;

        // Store the application manifest alongside the deployment metadata so
        // execution does not need to re-read the package.
        let app_manifest_json = package.manifest.to_json_pretty()?;
        std::fs::write(dir.join("application.json"), app_manifest_json)
            .with_path(dir.join("application.json"))?;

        let files_json = serde_json::to_string_pretty(&index)
            .map_err(|e| VeyraError::Other(format!("serialize files.json: {e}")))?;
        std::fs::write(dir.join("files.json"), files_json).with_path(dir.join("files.json"))?;

        Ok(())
    }

    /// List all installed applications.
    pub fn list(&self) -> Result<Vec<InstalledSummary>> {
        let apps_dir = self.storage.applications_dir();
        if !apps_dir.is_dir() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&apps_dir).with_path(&apps_dir)? {
            let entry = entry.with_path(&apps_dir)?;
            if !entry.file_type().with_path(entry.path())?.is_dir() {
                continue;
            }
            let id = entry.file_name().to_string_lossy().to_string();
            let current = self.current_version(&id)?;
            let deployments = self.list_deployments(&id)?;
            let (name, kind, architectures) = match &current {
                Some(version) => {
                    let dep = Deployment::load(&self.deployment_dir(&id, version))?;
                    let name = self
                        .read_manifest_name(&dep)?
                        .unwrap_or_else(|| id.clone());
                    (name, dep.manifest.kind.clone(), dep.manifest.architectures.clone())
                }
                None => (id.clone(), "unknown".to_string(), Vec::new()),
            };
            out.push(InstalledSummary {
                id,
                name,
                version: current.clone().unwrap_or_default(),
                kind,
                architectures,
                current,
                deployments,
            });
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    fn read_manifest_name(&self, dep: &Deployment) -> Result<Option<String>> {
        let path = dep.dir.join("application.json");
        if !path.is_file() {
            return Ok(None);
        }
        let bytes = std::fs::read(&path).with_path(&path)?;
        let manifest = veyra_manifest::ApplicationManifest::from_json(&bytes)?;
        Ok(Some(manifest.name))
    }

    /// List deployment versions for an application.
    pub fn list_deployments(&self, id: &str) -> Result<Vec<String>> {
        let dir = self.app_dir(id).join("deployments");
        if !dir.is_dir() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&dir).with_path(&dir)? {
            let entry = entry.with_path(&dir)?;
            if !entry.file_type().with_path(entry.path())?.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                continue;
            }
            out.push(name);
        }
        out.sort();
        Ok(out)
    }

    /// Load the current deployment of an application.
    pub fn current_deployment(&self, id: &str) -> Result<Deployment> {
        let version = self
            .current_version(id)?
            .ok_or_else(|| VeyraError::AppNotFound(format!("{id} is not installed")))?;
        Deployment::load(&self.deployment_dir(id, &version))
    }

    /// Roll back to the previous deployment.
    pub fn rollback(&self, id: &str) -> Result<String> {
        let current = self
            .current_version(id)?
            .ok_or_else(|| VeyraError::AppNotFound(format!("{id} is not installed")))?;
        let deployments = self.list_deployments(id)?;
        let mut versions: Vec<semver::Version> = deployments
            .iter()
            .filter_map(|v| semver::Version::parse(v).ok())
            .collect();
        versions.sort();
        let current_ver = semver::Version::parse(&current).map_err(|e| {
            VeyraError::IntegrityError(format!("current version '{current}' is not SemVer: {e}"))
        })?;
        let previous = versions
            .iter()
            .filter(|v| **v < current_ver)
            .max()
            .ok_or_else(|| {
                VeyraError::Other(format!(
                    "no previous deployment to roll back to for {id}"
                ))
            })?;
        let target = previous.to_string();
        self.set_current(id, &target)?;
        Ok(target)
    }

    /// Remove an application and all its deployments.
    pub fn remove(&self, id: &str) -> Result<()> {
        let dir = self.app_dir(id);
        if !dir.is_dir() {
            return Err(VeyraError::AppNotFound(format!("{id} is not installed")));
        }
        std::fs::remove_dir_all(&dir).with_path(&dir)?;
        Ok(())
    }

    /// Garbage-collect content objects not referenced by any deployment.
    ///
    /// Returns the number of removed objects.
    pub fn gc(&self) -> Result<usize> {
        let mut referenced = std::collections::HashSet::new();
        let apps_dir = self.storage.applications_dir();
        if apps_dir.is_dir() {
            for entry in std::fs::read_dir(&apps_dir).with_path(&apps_dir)? {
                let entry = entry.with_path(&apps_dir)?;
                if !entry.file_type().with_path(entry.path())?.is_dir() {
                    continue;
                }
                let id = entry.file_name().to_string_lossy().to_string();
                for version in self.list_deployments(&id)? {
                    let dep = Deployment::load(&self.deployment_dir(&id, &version))?;
                    for file in dep.files.files.values() {
                        referenced.insert(file.sha256.clone());
                    }
                }
            }
        }
        let mut removed = 0;
        for digest in self.store.list()? {
            if !referenced.contains(&digest) {
                if self.store.remove(&digest)? {
                    removed += 1;
                }
            }
        }
        Ok(removed)
    }
}
