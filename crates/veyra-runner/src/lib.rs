//! Shared application execution logic used by the `veyr` CLI and the
//! `veyra-manager` GUI.
//!
//! Resolves an installed application or a `.vapp` file into an
//! [`ExecutionRequest`], resolves its Runtime modules, and runs it through the
//! sandbox engine (`execution.md` Section 5).

use std::path::{Path, PathBuf};

use veyra_core::error::{Result, VeyraError};
use veyra_core::Scope;
use veyra_manifest::permissions::Permissions;
use veyra_manifest::{ApplicationManifest, ExecutionMode};
use veyra_package::Package;
use veyra_runtime::{GpuCache, RuntimeStore};
use veyra_sandbox::{
    inspect_host, ExecutionPlan, ExecutionRequest, ExecutionResult, PortableProfile, SandboxEngine,
};
use veyra_storage::InstalledApp;

/// Options for running an application.
#[derive(Debug, Clone)]
pub struct RunOptions {
    /// Requested execution mode; `None` uses the manifest default.
    pub mode: Option<ExecutionMode>,
    /// Portable isolation profile (only used in Portable mode).
    pub portable_profile: PortableProfile,
    /// Entrypoint name; `None` uses the default entrypoint.
    pub entrypoint: Option<String>,
    /// Arguments passed to the application.
    pub args: Vec<String>,
}

impl Default for RunOptions {
    fn default() -> Self {
        RunOptions {
            mode: None,
            portable_profile: PortableProfile::None,
            entrypoint: None,
            args: Vec::new(),
        }
    }
}

/// A planned run: the request, the plan, and the temporary directory guard
/// used for portable `.vapp` execution.
pub struct PlannedRun {
    pub request: ExecutionRequest,
    pub plan: ExecutionPlan,
    _temp_guard: Option<tempfile::TempDir>,
}

/// Default permissions used when a manifest omits its `permissions` object.
pub fn default_permissions() -> Permissions {
    Permissions {
        schema: None,
        network: Default::default(),
        filesystem: Vec::new(),
        display: Default::default(),
        audio: None,
        devices: Default::default(),
        ipc: None,
        process: None,
    }
}

/// Resolve the Runtime required by a manifest and return the module
/// directories to expose to the application.
///
/// Bundled Runtimes are not resolved here; they are part of the package
/// content and are handled by the execution engine.
pub fn resolve_runtime_modules(
    scope: Scope,
    manifest: &ApplicationManifest,
) -> Result<Vec<PathBuf>> {
    if manifest.runtime.mode == veyra_manifest::RuntimeMode::Bundled {
        return Ok(Vec::new());
    }
    let store = RuntimeStore::new(scope);
    // A Runtime always provides its `base` module; applications that do not
    // list modules still need the base userland.
    let mut modules = manifest.runtime.modules.clone().unwrap_or_default();
    if modules.is_empty() {
        modules.push("base".to_string());
    }
    let resolution = store.resolve(&manifest.runtime.id, &manifest.runtime.version, &modules)?;

    // Check host GPU driver compatibility against the Runtime's declared
    // requirements (`execution.md` Section 4.2).
    if let Some(requirements) = &resolution.descriptor.host_requirements {
        let host_gpu = veyra_runtime::gpu::inspect_host();
        let cache = GpuCache::new(scope.state_dir());
        let key = veyra_runtime::gpu::cache_key(&host_gpu, &resolution.descriptor);
        let compatibility = cache.get(&key).unwrap_or_else(|| {
            let result = veyra_runtime::gpu::check(requirements, &host_gpu);
            let _ = cache.put(&key, &result);
            result
        });
        if !compatibility.compatible {
            for diagnostic in &compatibility.diagnostics {
                eprintln!("warning: GPU compatibility: {diagnostic}");
            }
        }
    }

    let mut dirs = Vec::new();
    for module in &resolution.modules {
        dirs.push(store.module_dir(
            &resolution.runtime,
            &resolution.descriptor.version,
            module,
        ));
    }
    Ok(dirs)
}

/// Plan a run of an installed application.
pub fn plan_installed(scope: Scope, id: &str, options: &RunOptions) -> Result<PlannedRun> {
    let app = InstalledApp::new(scope);
    let deployment = app.current_deployment(id)?;
    let manifest_path = deployment.dir.join("application.json");
    let manifest_bytes = std::fs::read(&manifest_path).map_err(|e| VeyraError::Io {
        path: manifest_path.clone(),
        source: e,
    })?;
    let manifest = ApplicationManifest::from_json(&manifest_bytes)?;
    let data_dir = scope.root().join("state").join("data").join(&manifest.id);
    std::fs::create_dir_all(&data_dir).map_err(|e| VeyraError::Io {
        path: data_dir.clone(),
        source: e,
    })?;
    let permissions = manifest
        .permissions
        .clone()
        .unwrap_or_else(default_permissions);
    build_plan(
        scope,
        deployment.root(),
        data_dir,
        manifest,
        permissions,
        options,
        None,
    )
}

/// Plan a run of a `.vapp` / `.vapply` file without installing it.
pub fn plan_package_file(path: &Path, options: &RunOptions) -> Result<PlannedRun> {
    let package = Package::open(path)?;
    let content = package.extract_layers()?;
    let temp = tempfile::tempdir().map_err(|e| VeyraError::Other(e.to_string()))?;
    for (rel, data) in &content.files {
        let dest = temp.path().join(rel);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).map_err(|e| VeyraError::Other(e.to_string()))?;
        }
        std::fs::write(&dest, data).map_err(|e| VeyraError::Other(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = content.modes.get(rel).copied().unwrap_or(0o644);
            std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(mode))
                .map_err(|e| VeyraError::Other(e.to_string()))?;
        }
    }
    let data_dir = temp.path().join(".veyra-data");
    std::fs::create_dir_all(&data_dir).map_err(|e| VeyraError::Other(e.to_string()))?;
    let permissions = package
        .manifest
        .permissions
        .clone()
        .unwrap_or_else(default_permissions);
    build_plan(
        Scope::User,
        temp.path().to_path_buf(),
        data_dir,
        package.manifest.clone(),
        permissions,
        options,
        Some(temp),
    )
}

fn build_plan(
    scope: Scope,
    app_root: PathBuf,
    data_dir: PathBuf,
    manifest: ApplicationManifest,
    permissions: Permissions,
    options: &RunOptions,
    temp_guard: Option<tempfile::TempDir>,
) -> Result<PlannedRun> {
    let ep = manifest.select_entrypoint(options.entrypoint.as_deref())?;
    let mut effective_args = ep.arguments.clone().unwrap_or_default();
    effective_args.extend(options.args.iter().cloned());

    let execution_mode = options.mode.unwrap_or(manifest.execution.default);

    let request = ExecutionRequest {
        app_root,
        data_dir,
        manifest: manifest.clone(),
        permissions,
        mode: execution_mode,
        portable_profile: options.portable_profile,
        runtime_modules: resolve_runtime_modules(scope, &manifest)?,
        args: effective_args,
        host: inspect_host(),
    };

    let engine = SandboxEngine::new();
    let plan = engine.plan(&request)?;
    Ok(PlannedRun {
        request,
        plan,
        _temp_guard: temp_guard,
    })
}

/// Execute a planned run.
pub fn execute(planned: &PlannedRun) -> Result<ExecutionResult> {
    SandboxEngine::new().execute(&planned.request)
}

/// Plan and execute an installed application in one call.
pub fn run_installed(scope: Scope, id: &str, options: &RunOptions) -> Result<ExecutionResult> {
    let planned = plan_installed(scope, id, options)?;
    execute(&planned)
}

/// Plan and execute a package file in one call.
pub fn run_package_file(path: &Path, options: &RunOptions) -> Result<ExecutionResult> {
    let planned = plan_package_file(path, options)?;
    execute(&planned)
}

/// Parse a mode name (`sandbox` or `portable`).
pub fn parse_mode(name: &str) -> Result<ExecutionMode> {
    match name {
        "sandbox" => Ok(ExecutionMode::Sandbox),
        "portable" => Ok(ExecutionMode::Portable),
        other => Err(VeyraError::ModeUnsupported(format!(
            "unknown execution mode '{other}'; expected sandbox or portable"
        ))),
    }
}
