//! Installed Runtime storage (`runtime.md` Section 9).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use veyra_core::error::{IoContext, Result, VeyraError};
use veyra_core::hash::sha256_bytes;
use veyra_core::time::now_rfc3339;
use veyra_core::Scope;
use veyra_storage::ContentStore;

use crate::bundle::RuntimeBundle;
use crate::{Resolution, Resolver, RuntimeDescriptor};

/// A file entry in a Runtime's `files.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeFile {
    pub sha256: String,
    pub size: u64,
}

/// The Runtime file index (`files.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuntimeFilesIndex {
    pub schema: String,
    /// module -> (relative path -> file)
    pub modules: BTreeMap<String, BTreeMap<String, RuntimeFile>>,
}

/// Summary of an installed Runtime version.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledRuntime {
    pub id: String,
    pub version: String,
    pub modules: Vec<String>,
    pub abi_family: String,
    pub abi_revision: u32,
}

/// Manages installed Runtimes in a scope.
#[derive(Debug, Clone)]
pub struct RuntimeStore {
    root: PathBuf,
    store: ContentStore,
}

impl RuntimeStore {
    pub fn new(scope: Scope) -> Self {
        let root = scope.root();
        let store = ContentStore::new(root.join("objects").join("sha256"));
        RuntimeStore { root, store }
    }

    /// Create a Runtime store rooted at an explicit directory.
    pub fn with_root(root: PathBuf) -> Self {
        let store = ContentStore::new(root.join("objects").join("sha256"));
        RuntimeStore { root, store }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn runtimes_dir(&self) -> PathBuf {
        self.root.join("runtimes")
    }

    pub fn runtime_dir(&self, id: &str) -> PathBuf {
        self.runtimes_dir().join(id)
    }

    pub fn version_dir(&self, id: &str, version: &str) -> PathBuf {
        self.runtime_dir(id).join(version)
    }

    /// Install a Runtime bundle as an immutable version.
    pub fn install(&self, bundle: &RuntimeBundle) -> Result<InstalledRuntime> {
        let id = &bundle.descriptor.runtime;
        let version = &bundle.descriptor.version;
        let final_dir = self.version_dir(id, version);

        if final_dir.join("descriptor.json").is_file() {
            return self.load_installed(id, version);
        }

        let parent = self.runtime_dir(id);
        std::fs::create_dir_all(&parent).with_path(&parent)?;
        let tmp = parent.join(format!(".tmp-{version}-{}", std::process::id()));
        if tmp.exists() {
            std::fs::remove_dir_all(&tmp).with_path(&tmp)?;
        }
        std::fs::create_dir_all(&tmp).with_path(&tmp)?;

        let result = self.materialize(&tmp, bundle);
        if let Err(err) = result {
            let _ = std::fs::remove_dir_all(&tmp);
            return Err(err);
        }

        if final_dir.exists() {
            std::fs::remove_dir_all(&final_dir).with_path(&final_dir)?;
        }
        std::fs::rename(&tmp, &final_dir).with_path(&final_dir)?;

        // Update the convenience `current` reference.
        let current = parent.join("current");
        if current.is_symlink() || current.is_file() {
            let _ = std::fs::remove_file(&current);
        }
        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink(version, &current);
        }
        #[cfg(not(unix))]
        {
            let _ = std::fs::write(&current, version);
        }

        self.load_installed(id, version)
    }

    fn materialize(&self, dir: &Path, bundle: &RuntimeBundle) -> Result<()> {
        let descriptor_json = bundle.descriptor.to_json_pretty()?;
        std::fs::write(dir.join("descriptor.json"), descriptor_json)
            .with_path(dir.join("descriptor.json"))?;

        let mut index = RuntimeFilesIndex {
            schema: "org.veyra.runtime-files.v1".to_string(),
            modules: BTreeMap::new(),
        };

        for (module, files) in &bundle.modules {
            let module_dir = dir.join("modules").join(module);
            std::fs::create_dir_all(&module_dir).with_path(&module_dir)?;
            let mut module_index = BTreeMap::new();
            for (rel, data) in files {
                let digest = self.store.put(data)?;
                let dest = module_dir.join(rel);
                if let Some(parent) = dest.parent() {
                    std::fs::create_dir_all(parent).with_path(parent)?;
                }
                std::fs::write(&dest, data).with_path(&dest)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = bundle
                        .modes
                        .get(module)
                        .and_then(|m| m.get(rel))
                        .copied()
                        .unwrap_or(0o644);
                    std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(mode))
                        .with_path(&dest)?;
                }
                module_index.insert(
                    rel.clone(),
                    RuntimeFile {
                        sha256: digest,
                        size: data.len() as u64,
                    },
                );
            }
            index.modules.insert(module.clone(), module_index);
        }

        let index_json = serde_json::to_string_pretty(&index)
            .map_err(|e| VeyraError::Other(format!("serialize runtime files.json: {e}")))?;
        std::fs::write(dir.join("files.json"), index_json).with_path(dir.join("files.json"))?;
        Ok(())
    }

    /// Load an installed Runtime descriptor.
    pub fn load_descriptor(&self, id: &str, version: &str) -> Result<RuntimeDescriptor> {
        let path = self.version_dir(id, version).join("descriptor.json");
        let bytes = std::fs::read(&path).with_path(&path)?;
        RuntimeDescriptor::from_json(&bytes)
    }

    fn load_installed(&self, id: &str, version: &str) -> Result<InstalledRuntime> {
        let descriptor = self.load_descriptor(id, version)?;
        Ok(InstalledRuntime {
            id: descriptor.runtime.clone(),
            version: descriptor.version.clone(),
            modules: descriptor.modules.clone(),
            abi_family: descriptor.abi.family.clone(),
            abi_revision: descriptor.abi.revision,
        })
    }

    /// List all installed Runtime versions.
    pub fn list(&self) -> Result<Vec<InstalledRuntime>> {
        let dir = self.runtimes_dir();
        if !dir.is_dir() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&dir).with_path(&dir)? {
            let entry = entry.with_path(&dir)?;
            if !entry.file_type().with_path(entry.path())?.is_dir() {
                continue;
            }
            let id = entry.file_name().to_string_lossy().to_string();
            for version in self.list_versions(&id)? {
                if let Ok(installed) = self.load_installed(&id, &version) {
                    out.push(installed);
                }
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id).then(a.version.cmp(&b.version)));
        Ok(out)
    }

    /// List installed versions of a Runtime.
    pub fn list_versions(&self, id: &str) -> Result<Vec<String>> {
        let dir = self.runtime_dir(id);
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

    /// Build a resolver over all installed Runtimes.
    pub fn resolver(&self) -> Result<Resolver> {
        let mut resolver = Resolver::new();
        for installed in self.list()? {
            if let Ok(descriptor) = self.load_descriptor(&installed.id, &installed.version) {
                resolver.add(descriptor);
            }
        }
        Ok(resolver)
    }

    /// Resolve a Runtime requirement against installed Runtimes.
    pub fn resolve(
        &self,
        runtime: &str,
        version_req: &str,
        modules: &[String],
    ) -> Result<Resolution> {
        let resolver = self.resolver()?;
        resolver.resolve(runtime, version_req, modules)
    }

    /// Remove an installed Runtime version.
    ///
    /// Fails if the version is referenced by an installed application unless
    /// `force` is true. Returns the list of affected applications when forced.
    pub fn remove(&self, id: &str, version: &str, force: bool) -> Result<Vec<String>> {
        let dir = self.version_dir(id, version);
        if !dir.is_dir() {
            return Err(VeyraError::RuntimeError(format!(
                "runtime '{id}' version '{version}' is not installed"
            )));
        }
        let affected = self.referencing_apps(id, version)?;
        if !affected.is_empty() && !force {
            return Err(VeyraError::RuntimeError(format!(
                "runtime '{id}' {version} is referenced by: {}; pass --force to remove",
                affected.join(", ")
            )));
        }
        std::fs::remove_dir_all(&dir).with_path(&dir)?;
        Ok(affected)
    }

    /// Find installed applications whose deployment pins this Runtime version.
    pub fn referencing_apps(&self, id: &str, version: &str) -> Result<Vec<String>> {
        let apps_dir = self.root.join("applications");
        if !apps_dir.is_dir() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&apps_dir).with_path(&apps_dir)? {
            let entry = entry.with_path(&apps_dir)?;
            if !entry.file_type().with_path(entry.path())?.is_dir() {
                continue;
            }
            let app_id = entry.file_name().to_string_lossy().to_string();
            let deployments = entry.path().join("deployments");
            if !deployments.is_dir() {
                continue;
            }
            for dep in std::fs::read_dir(&deployments).with_path(&deployments)? {
                let dep = dep.with_path(deployments.clone())?;
                let manifest_path = dep.path().join("manifest.json");
                if !manifest_path.is_file() {
                    continue;
                }
                let bytes = std::fs::read(&manifest_path).with_path(&manifest_path)?;
                let manifest: serde_json::Value = match serde_json::from_slice(&bytes) {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                let runtime = manifest.get("runtime");
                let matches = runtime
                    .and_then(|r| r.get("id"))
                    .and_then(|v| v.as_str())
                    .map(|v| v == id)
                    .unwrap_or(false)
                    && runtime
                        .and_then(|r| r.get("version"))
                        .and_then(|v| v.as_str())
                        .map(|v| v == version)
                        .unwrap_or(false);
                if matches && !out.contains(&app_id) {
                    out.push(app_id.clone());
                }
            }
        }
        Ok(out)
    }

    /// Verify an installed Runtime's files against the content store.
    pub fn verify(&self, id: &str, version: &str) -> Result<()> {
        let dir = self.version_dir(id, version);
        let index_path = dir.join("files.json");
        let bytes = std::fs::read(&index_path).with_path(&index_path)?;
        let index: RuntimeFilesIndex = serde_json::from_slice(&bytes)
            .map_err(|e| VeyraError::IntegrityError(format!("invalid runtime files.json: {e}")))?;
        for (module, files) in &index.modules {
            for (rel, file) in files {
                if !self.store.has(&file.sha256) {
                    return Err(VeyraError::IntegrityError(format!(
                        "missing content object {} for {module}/{rel}",
                        file.sha256
                    )));
                }
                let path = dir.join("modules").join(module).join(rel);
                let data = std::fs::read(&path).with_path(&path)?;
                let digest = sha256_bytes(&data);
                if digest != file.sha256 {
                    return Err(VeyraError::ChecksumMismatch {
                        path: format!("{module}/{rel}"),
                        expected: file.sha256.clone(),
                        actual: digest,
                    });
                }
            }
        }
        Ok(())
    }

    /// Path of a module directory inside an installed Runtime.
    pub fn module_dir(&self, id: &str, version: &str, module: &str) -> PathBuf {
        self.version_dir(id, version).join("modules").join(module)
    }
}

/// A Runtime bundle builder used by tests and tools.
pub fn make_bundle(
    descriptor: RuntimeDescriptor,
    modules: BTreeMap<String, BTreeMap<String, Vec<u8>>>,
) -> RuntimeBundle {
    RuntimeBundle {
        descriptor,
        modules,
        modes: BTreeMap::new(),
    }
}

/// Timestamp helper for Runtime installation records.
pub fn installed_at() -> String {
    now_rfc3339()
}
