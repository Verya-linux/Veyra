//! `veyr` — the Veyra package manager CLI.

use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};

use veyra_core::error::{Result, VeyraError};
use veyra_core::hash::sha256_file;
use veyra_core::Scope;
use veyra_manifest::permissions::Permissions;
use veyra_manifest::{ApplicationManifest, ExecutionMode};
use veyra_package::{Package, PackageKind, SignatureStatus};
use veyra_repository::{
    add_repository, install_from_repository, refresh_repository, search_repositories,
    RepositoryConfigStore,
};
use veyra_runtime::{RuntimeBundle, RuntimeStore};
use veyra_sandbox::{
    inspect_host, parse_profile, ExecutionRequest, PortableProfile, SandboxEngine, SecurityState,
};
use veyra_storage::InstalledApp;

#[derive(Parser)]
#[command(name = "veyr", version, about = "Veyra package manager")]
struct Cli {
    /// Use the system-wide installation scope.
    #[arg(long, global = true)]
    system: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Install an application from a .vapply file or a configured repository.
    Install {
        /// Path to a package file, or an application ID to install from a repository.
        package: String,
        /// Allow installing an unsigned package.
        #[arg(long)]
        allow_unsigned: bool,
        /// Install a specific version from a repository.
        #[arg(long)]
        version: Option<String>,
    },
    /// Remove an installed application.
    Remove { id: String },
    /// Run an application.
    Run {
        /// Application ID or path to a .vapp file.
        target: String,
        /// Execution mode: sandbox or portable.
        #[arg(long)]
        mode: Option<String>,
        /// Portable isolation profile: none, filesystem, network, or full.
        #[arg(long)]
        isolate: Option<String>,
        /// Entrypoint name.
        #[arg(long)]
        entrypoint: Option<String>,
        /// Arguments passed to the application.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Show information about an installed application or package file.
    Info { target: String },
    /// List installed applications.
    List,
    /// Verify an installed application or a package file.
    Verify {
        target: String,
        /// Trusted Ed25519 public key in hex.
        #[arg(long)]
        key: Vec<String>,
    },
    /// Roll back an application to its previous deployment.
    Rollback { id: String },
    /// Remove unreferenced content objects.
    Gc,
    /// Convert a package between .vapp and .vapply.
    Convert {
        input: PathBuf,
        /// Target kind: portable or installable.
        #[arg(long)]
        to: String,
        /// Output path.
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Runtime management.
    Runtime {
        #[command(subcommand)]
        command: RuntimeCommands,
    },
    /// Repository management.
    Repo {
        #[command(subcommand)]
        command: RepoCommands,
    },
    /// Search configured repositories.
    Search { query: String },
    /// Update an application from its repository.
    Update { id: String },
    /// Update all installed applications from their repositories.
    Upgrade,
    /// Permission management.
    Permission {
        #[command(subcommand)]
        command: PermissionCommands,
    },
}

#[derive(Subcommand)]
enum PermissionCommands {
    /// Show the permissions of an installed application or package file.
    List { target: String },
    /// Set a permission state for an installed application.
    Set {
        /// Application ID.
        id: String,
        /// Permission identifier, for example `network.internet`.
        permission: String,
        /// State: allow, deny, or ask.
        state: String,
    },
    /// List built-in permission profiles.
    Profiles,
}

#[derive(Subcommand)]
enum RuntimeCommands {
    /// List installed Runtimes.
    List,
    /// Show information about an installed Runtime.
    Info { id: String },
    /// Install a Runtime from a .vrt bundle.
    Install {
        /// Path to the Runtime bundle.
        bundle: PathBuf,
    },
    /// Remove an installed Runtime version.
    Remove {
        id: String,
        version: String,
        /// Remove even if an installed application references it.
        #[arg(long)]
        force: bool,
    },
    /// Verify an installed Runtime.
    Verify { id: String, version: String },
}

#[derive(Subcommand)]
enum RepoCommands {
    /// List configured repositories.
    List,
    /// Add a repository from a local directory or URL.
    Add {
        /// Local directory or base URL of the repository.
        location: String,
        /// Confirm the root key fingerprint without prompting.
        #[arg(long)]
        yes: bool,
    },
    /// Remove a configured repository.
    Remove { name: String },
    /// Refresh repository metadata (all repositories if no name is given).
    Refresh { name: Option<String> },
}

fn main() {
    let cli = Cli::parse();
    let scope = if cli.system {
        Scope::System
    } else {
        Scope::User
    };
    if let Err(err) = run(cli, scope) {
        eprintln!("error [{}]: {err}", err.class());
        std::process::exit(1);
    }
}

fn run(cli: Cli, scope: Scope) -> Result<()> {
    match cli.command {
        Commands::Install {
            package,
            allow_unsigned,
            version,
        } => cmd_install(scope, &package, allow_unsigned, version.as_deref()),
        Commands::Remove { id } => cmd_remove(scope, &id),
        Commands::Run {
            target,
            mode,
            isolate,
            entrypoint,
            args,
        } => cmd_run(
            scope,
            &target,
            mode.as_deref(),
            isolate.as_deref(),
            entrypoint.as_deref(),
            &args,
        ),
        Commands::Info { target } => cmd_info(scope, &target),
        Commands::List => cmd_list(scope),
        Commands::Verify { target, key } => cmd_verify(scope, &target, &key),
        Commands::Rollback { id } => cmd_rollback(scope, &id),
        Commands::Gc => cmd_gc(scope),
        Commands::Convert { input, to, output } => cmd_convert(&input, &to, output.as_deref()),
        Commands::Runtime { command } => cmd_runtime(scope, command),
        Commands::Repo { command } => cmd_repo(scope, command),
        Commands::Search { query } => cmd_search(scope, &query),
        Commands::Update { id } => cmd_update(scope, &id),
        Commands::Upgrade => cmd_upgrade(scope),
        Commands::Permission { command } => cmd_permission(scope, command),
    }
}

fn cmd_install(
    scope: Scope,
    target: &str,
    allow_unsigned: bool,
    version: Option<&str>,
) -> Result<()> {
    let path = Path::new(target);
    if path.is_file() {
        let package = Package::open(path)?;
        if package.descriptor.kind != PackageKind::Installable {
            return Err(VeyraError::KindMismatch(
                "only .vapply packages can be installed; use `veyr run` for .vapp".to_string(),
            ));
        }
        if package.signatures.is_empty() && !allow_unsigned {
            return Err(VeyraError::SignatureInvalid(
                "package is unsigned; pass --allow-unsigned to install it anyway".to_string(),
            ));
        }
        let package_sha256 = sha256_file(path)?;
        let app = InstalledApp::new(scope);
        let deployment = app.install(&package, &package_sha256)?;
        println!(
            "installed {} {} ({})",
            deployment.manifest.id, deployment.manifest.version, deployment.manifest.kind
        );
        return Ok(());
    }

    // Install from a configured repository.
    let config_store = RepositoryConfigStore::new(scope);
    let (package, repository) = install_from_repository(&config_store, target, version)?;
    if package.descriptor.kind != PackageKind::Installable {
        return Err(VeyraError::KindMismatch(
            "repository package is not installable".to_string(),
        ));
    }
    let bytes = package.to_bytes()?;
    let package_sha256 = veyra_core::hash::sha256_bytes(&bytes);
    let app = InstalledApp::new(scope);
    let deployment = app.install(&package, &package_sha256)?;
    println!(
        "installed {} {} from repository '{}'",
        deployment.manifest.id, deployment.manifest.version, repository
    );
    Ok(())
}

fn cmd_remove(scope: Scope, id: &str) -> Result<()> {
    let app = InstalledApp::new(scope);
    app.remove(id)?;
    println!("removed {id}");
    Ok(())
}

fn cmd_run(
    scope: Scope,
    target: &str,
    mode: Option<&str>,
    isolate: Option<&str>,
    entrypoint: Option<&str>,
    args: &[String],
) -> Result<()> {
    let host = inspect_host();
    let path = Path::new(target);

    let (app_root, data_dir, manifest, permissions, temp_guard) = if path.is_file() {
        // Portable execution of a .vapp file.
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
        let permissions = package.manifest.permissions.clone().unwrap_or_else(default_permissions);
        (
            temp.path().to_path_buf(),
            data_dir,
            package.manifest.clone(),
            permissions,
            Some(temp),
        )
    } else {
        let app = InstalledApp::new(scope);
        let deployment = app.current_deployment(target)?;
        let manifest_path = deployment.dir.join("application.json");
        let manifest_bytes = std::fs::read(&manifest_path).map_err(|e| VeyraError::Io {
            path: manifest_path.clone(),
            source: e,
        })?;
        let manifest = ApplicationManifest::from_json(&manifest_bytes)?;
        let data_dir = scope
            .root()
            .join("state")
            .join("data")
            .join(&manifest.id);
        std::fs::create_dir_all(&data_dir).map_err(|e| VeyraError::Io {
            path: data_dir.clone(),
            source: e,
        })?;
        let permissions = manifest.permissions.clone().unwrap_or_else(default_permissions);
        (
            deployment.root(),
            data_dir,
            manifest,
            permissions,
            None,
        )
    };

    let ep = manifest.select_entrypoint(entrypoint)?;
    let mut effective_args = ep.arguments.clone().unwrap_or_default();
    effective_args.extend(args.iter().cloned());

    let execution_mode = match mode {
        Some("sandbox") => ExecutionMode::Sandbox,
        Some("portable") => ExecutionMode::Portable,
        Some(other) => {
            return Err(VeyraError::ModeUnsupported(format!(
                "unknown execution mode '{other}'; expected sandbox or portable"
            )))
        }
        None => manifest.execution.default,
    };

    let portable_profile = match isolate {
        Some(name) => {
            let profile = parse_profile(name)?;
            match profile {
                veyra_sandbox::IsolationProfile::Builtin(p) => p,
                veyra_sandbox::IsolationProfile::Repository { .. } => PortableProfile::None,
            }
        }
        None => PortableProfile::None,
    };

    let request = ExecutionRequest {
        app_root,
        data_dir,
        manifest: manifest.clone(),
        permissions,
        mode: execution_mode,
        portable_profile,
        runtime_modules: resolve_runtime_modules(scope, &manifest)?,
        args: effective_args,
        host,
    };

    let engine = SandboxEngine::new();
    let plan = engine.plan(&request)?;
    print_security_state(&plan.security_state);
    for warning in &plan.warnings {
        eprintln!("warning: {warning}");
    }

    let result = engine.execute(&request)?;
    drop(temp_guard);
    if !result.status.success() {
        std::process::exit(result.status.code().unwrap_or(1));
    }
    Ok(())
}

fn default_permissions() -> Permissions {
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
fn resolve_runtime_modules(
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
    let resolution = store.resolve(
        &manifest.runtime.id,
        &manifest.runtime.version,
        &modules,
    )?;

    // Check host GPU driver compatibility against the Runtime's declared
    // requirements (`execution.md` Section 4.2).
    if let Some(requirements) = &resolution.descriptor.host_requirements {
        let host_gpu = veyra_runtime::gpu::inspect_host();
        let cache = veyra_runtime::GpuCache::new(scope.state_dir());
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

fn print_security_state(state: &SecurityState) {
    let label = state.derived_label();
    let mechanisms: Vec<String> = state
        .mechanisms
        .iter()
        .map(|(name, s)| {
            let status = match s {
                veyra_sandbox::MechanismState::Available => "available",
                veyra_sandbox::MechanismState::Unavailable => "unavailable",
            };
            format!("{name}={status}")
        })
        .collect();
    eprintln!("security: {label} ({})", mechanisms.join(", "));
}

fn cmd_info(scope: Scope, target: &str) -> Result<()> {
    let path = Path::new(target);
    if path.is_file() {
        let package = Package::open(path)?;
        println!("id:            {}", package.descriptor.id);
        println!("name:          {}", package.manifest.name);
        println!("version:       {}", package.descriptor.version);
        println!("kind:          {:?}", package.descriptor.kind);
        println!("architecture:  {}", package.descriptor.architecture.join(", "));
        println!(
            "runtime:       {} {}",
            package.manifest.runtime.id, package.manifest.runtime.version
        );
        println!("layers:        {}", package.descriptor.layers.len());
        println!("signatures:    {}", package.signatures.len());
        if let Some(perms) = &package.manifest.permissions {
            println!("permissions:");
            for line in veyra_security::describe_permissions(perms) {
                println!("  {:<8} {} [{}]", line.state, line.description, line.id);
            }
        }
        return Ok(());
    }
    let app = InstalledApp::new(scope);
    let deployment = app.current_deployment(target)?;
    println!("id:            {}", deployment.manifest.id);
    println!("version:       {}", deployment.manifest.version);
    println!("kind:          {}", deployment.manifest.kind);
    println!(
        "architecture:  {}",
        deployment.manifest.architectures.join(", ")
    );
    println!("installed_at:  {}", deployment.manifest.installed_at);
    println!("files:         {}", deployment.files.files.len());
    println!("symlinks:      {}", deployment.files.symlinks.len());
    let host = inspect_host();
    println!(
        "security:      {} (host)",
        host.state.derived_label()
    );
    let manifest_path = deployment.dir.join("application.json");
    if manifest_path.is_file() {
        if let Ok(bytes) = std::fs::read(&manifest_path) {
            if let Ok(manifest) = ApplicationManifest::from_json(&bytes) {
                if let Some(perms) = &manifest.permissions {
                    println!("permissions:");
                    for line in veyra_security::describe_permissions(perms) {
                        println!("  {:<8} {} [{}]", line.state, line.description, line.id);
                    }
                }
            }
        }
    }
    Ok(())
}

fn cmd_list(scope: Scope) -> Result<()> {
    let app = InstalledApp::new(scope);
    let apps = app.list()?;
    if apps.is_empty() {
        println!("no applications installed");
        return Ok(());
    }
    for a in apps {
        println!("{} {} ({})", a.id, a.version, a.name);
    }
    Ok(())
}

fn cmd_verify(scope: Scope, target: &str, keys: &[String]) -> Result<()> {
    let path = Path::new(target);
    if path.is_file() {
        let package = Package::open(path)?;
        let trusted: Vec<_> = keys
            .iter()
            .map(|k| veyra_package::parse_verifying_key(k))
            .collect::<Result<Vec<_>>>()?;
        let report = package.verify(&trusted)?;
        println!("checksums: ok");
        println!("layers: ok");
        println!("identity: ok");
        match report.signature_status {
            SignatureStatus::Verified { key_id } => println!("signature: verified ({key_id})"),
            SignatureStatus::Untrusted => println!("signature: untrusted"),
            SignatureStatus::Unsigned => println!("signature: unsigned"),
        }
        return Ok(());
    }
    let app = InstalledApp::new(scope);
    let deployment = app.current_deployment(target)?;
    deployment.verify(&app.store)?;
    println!(
        "{} {}: ok",
        deployment.manifest.id, deployment.manifest.version
    );
    Ok(())
}

fn cmd_rollback(scope: Scope, id: &str) -> Result<()> {
    let app = InstalledApp::new(scope);
    let version = app.rollback(id)?;
    println!("rolled back {id} to {version}");
    Ok(())
}

fn cmd_gc(scope: Scope) -> Result<()> {
    let app = InstalledApp::new(scope);
    let removed = app.gc()?;
    println!("removed {removed} unreferenced object(s)");
    Ok(())
}

fn cmd_convert(input: &Path, to: &str, output: Option<&Path>) -> Result<()> {
    let package = Package::open(input)?;
    let target = match to {
        "portable" => PackageKind::Portable,
        "installable" => PackageKind::Installable,
        other => {
            return Err(VeyraError::Validation(format!(
                "unknown target kind '{other}'; expected portable or installable"
            )))
        }
    };
    let converted = package.convert(target)?;
    let out_path = match output {
        Some(p) => p.to_path_buf(),
        None => {
            let stem = input.with_extension("");
            stem.with_extension(target.extension())
        }
    };
    let bytes = converted.to_bytes()?;
    std::fs::write(&out_path, bytes).map_err(|source| VeyraError::Io {
        path: out_path.clone(),
        source,
    })?;
    println!("wrote {}", out_path.display());
    Ok(())
}

fn cmd_runtime(scope: Scope, command: RuntimeCommands) -> Result<()> {
    let store = RuntimeStore::new(scope);
    match command {
        RuntimeCommands::List => {
            let runtimes = store.list()?;
            if runtimes.is_empty() {
                println!("no runtimes installed");
                return Ok(());
            }
            for r in runtimes {
                println!(
                    "{} {} ({} modules, abi {} r{})",
                    r.id,
                    r.version,
                    r.modules.len(),
                    r.abi_family,
                    r.abi_revision
                );
            }
            Ok(())
        }
        RuntimeCommands::Info { id } => {
            let versions = store.list_versions(&id)?;
            if versions.is_empty() {
                return Err(VeyraError::RuntimeError(format!(
                    "runtime '{id}' is not installed"
                )));
            }
            println!("runtime: {id}");
            for version in versions {
                let descriptor = store.load_descriptor(&id, &version)?;
                println!("version: {}", descriptor.version);
                println!("  abi: {} r{} ({} >= {})", descriptor.abi.family, descriptor.abi.revision, descriptor.abi.libc, descriptor.abi.minimum_glibc);
                println!("  modules: {}", descriptor.modules.join(", "));
            }
            Ok(())
        }
        RuntimeCommands::Install { bundle } => {
            let bytes = std::fs::read(&bundle).map_err(|source| VeyraError::Io {
                path: bundle.clone(),
                source,
            })?;
            let bundle = RuntimeBundle::from_bytes(&bytes)?;
            let installed = store.install(&bundle)?;
            println!(
                "installed runtime {} {} ({} modules)",
                installed.id,
                installed.version,
                installed.modules.len()
            );
            Ok(())
        }
        RuntimeCommands::Remove {
            id,
            version,
            force,
        } => {
            let affected = store.remove(&id, &version, force)?;
            println!("removed runtime {id} {version}");
            if !affected.is_empty() {
                println!("affected applications: {}", affected.join(", "));
            }
            Ok(())
        }
        RuntimeCommands::Verify { id, version } => {
            store.verify(&id, &version)?;
            println!("{id} {version}: ok");
            Ok(())
        }
    }
}

fn cmd_repo(scope: Scope, command: RepoCommands) -> Result<()> {
    let store = RepositoryConfigStore::new(scope);
    match command {
        RepoCommands::List => {
            let configs = store.load()?;
            if configs.repositories.is_empty() {
                println!("no repositories configured");
                return Ok(());
            }
            for r in configs.repositories {
                println!(
                    "{} ({}) {} priority={}",
                    r.name,
                    r.kind,
                    r.location,
                    r.priority_override.unwrap_or_else(|| r.metadata.priority.unwrap_or(50))
                );
            }
            Ok(())
        }
        RepoCommands::Add { location, yes } => {
            let config = add_repository(&store, &location, |fingerprint| {
                println!("repository root key fingerprint: {fingerprint}");
                if yes {
                    return true;
                }
                // Non-interactive default: require --yes to confirm.
                false
            })?;
            println!("added repository '{}'", config.name);
            Ok(())
        }
        RepoCommands::Remove { name } => {
            store.remove(&name)?;
            println!("removed repository '{name}'");
            Ok(())
        }
        RepoCommands::Refresh { name } => {
            match name {
                Some(name) => {
                    let config = refresh_repository(&store, &name)?;
                    println!(
                        "refreshed repository '{}' (targets v{})",
                        config.name,
                        config
                            .trusted_versions
                            .get("targets.json")
                            .copied()
                            .unwrap_or(0)
                    );
                }
                None => {
                    let configs = store.load()?;
                    for r in configs.repositories {
                        let config = refresh_repository(&store, &r.name)?;
                        println!(
                            "refreshed repository '{}' (targets v{})",
                            config.name,
                            config
                                .trusted_versions
                                .get("targets.json")
                                .copied()
                                .unwrap_or(0)
                        );
                    }
                }
            }
            Ok(())
        }
    }
}

fn cmd_search(scope: Scope, query: &str) -> Result<()> {
    let store = RepositoryConfigStore::new(scope);
    let results = search_repositories(&store, query)?;
    if results.is_empty() {
        println!("no matching applications");
        return Ok(());
    }
    for (repository, entry) in results {
        println!(
            "{} {} [{}] {}",
            entry.id,
            entry.versions.join(", "),
            repository,
            entry.name
        );
    }
    Ok(())
}

fn cmd_update(scope: Scope, id: &str) -> Result<()> {
    let config_store = RepositoryConfigStore::new(scope);
    let (package, repository) = install_from_repository(&config_store, id, None)?;
    let bytes = package.to_bytes()?;
    let package_sha256 = veyra_core::hash::sha256_bytes(&bytes);
    let app = InstalledApp::new(scope);
    let deployment = app.install(&package, &package_sha256)?;
    println!(
        "updated {} to {} from repository '{}'",
        deployment.manifest.id, deployment.manifest.version, repository
    );
    Ok(())
}

fn cmd_upgrade(scope: Scope) -> Result<()> {
    let app = InstalledApp::new(scope);
    let apps = app.list()?;
    if apps.is_empty() {
        println!("no applications installed");
        return Ok(());
    }
    let config_store = RepositoryConfigStore::new(scope);
    for installed in apps {
        match install_from_repository(&config_store, &installed.id, None) {
            Ok((package, repository)) => {
                let bytes = package.to_bytes()?;
                let package_sha256 = veyra_core::hash::sha256_bytes(&bytes);
                let deployment = app.install(&package, &package_sha256)?;
                println!(
                    "updated {} to {} from repository '{}'",
                    deployment.manifest.id, deployment.manifest.version, repository
                );
            }
            Err(err) => {
                eprintln!("warning: could not update {}: {err}", installed.id);
            }
        }
    }
    Ok(())
}

fn cmd_permission(scope: Scope, command: PermissionCommands) -> Result<()> {
    match command {
        PermissionCommands::List { target } => {
            let path = Path::new(&target);
            let perms = if path.is_file() {
                let package = Package::open(path)?;
                package.manifest.permissions.clone().unwrap_or_else(default_permissions)
            } else {
                let app = InstalledApp::new(scope);
                let deployment = app.current_deployment(&target)?;
                let manifest_path = deployment.dir.join("application.json");
                let manifest_bytes = std::fs::read(&manifest_path).map_err(|e| VeyraError::Io {
                    path: manifest_path.clone(),
                    source: e,
                })?;
                let manifest = ApplicationManifest::from_json(&manifest_bytes)?;
                manifest.permissions.clone().unwrap_or_else(default_permissions)
            };
            for line in veyra_security::describe_permissions(&perms) {
                println!("{:<10} {} [{}]", line.state, line.description, line.id);
            }
            Ok(())
        }
        PermissionCommands::Set {
            id,
            permission,
            state,
        } => {
            let new_state = match state.as_str() {
                "allow" => veyra_manifest::permissions::PermissionState::Allow,
                "deny" => veyra_manifest::permissions::PermissionState::Deny,
                "ask" => veyra_manifest::permissions::PermissionState::Ask,
                other => {
                    return Err(VeyraError::Validation(format!(
                        "unknown permission state '{other}'; expected allow, deny, or ask"
                    )))
                }
            };
            let app = InstalledApp::new(scope);
            let deployment = app.current_deployment(&id)?;
            let manifest_path = deployment.dir.join("application.json");
            let manifest_bytes = std::fs::read(&manifest_path).map_err(|e| VeyraError::Io {
                path: manifest_path.clone(),
                source: e,
            })?;
            let mut manifest = ApplicationManifest::from_json(&manifest_bytes)?;
            let perms = manifest.permissions.get_or_insert_with(default_permissions);
            apply_permission_state(perms, &permission, new_state)?;
            let json = manifest.to_json_pretty()?;
            std::fs::write(&manifest_path, json).map_err(|e| VeyraError::Io {
                path: manifest_path.clone(),
                source: e,
            })?;
            println!("set {permission} = {state} for {id}");
            Ok(())
        }
        PermissionCommands::Profiles => {
            let profiles = veyra_security::builtin_profiles();
            for (name, profile) in profiles {
                println!("{name}");
                if let Some(net) = &profile.permissions.network {
                    if let Some(internet) = net.internet {
                        println!("  network.internet: {:?}", internet);
                    }
                    if let Some(local) = net.local_network {
                        println!("  network.local_network: {:?}", local);
                    }
                }
                if let Some(display) = &profile.permissions.display {
                    if let Some(wayland) = display.wayland {
                        println!("  display.wayland: {:?}", wayland);
                    }
                    if let Some(x11) = display.x11 {
                        println!("  display.x11: {:?}", x11);
                    }
                }
            }
            Ok(())
        }
    }
}

fn apply_permission_state(
    perms: &mut Permissions,
    permission: &str,
    state: veyra_manifest::permissions::PermissionState,
) -> Result<()> {
    use veyra_manifest::permissions::PermissionState;
    match permission {
        "network.internet" => perms.network.internet = state,
        "network.local_network" => perms.network.local_network = state,
        "display.wayland" => perms.display.wayland = state,
        "display.x11" => perms.display.x11 = state,
        "devices.camera" => perms.devices.camera = state,
        "devices.usb" => perms.devices.usb = state,
        "devices.gpu" => perms.devices.gpu = state,
        "audio.playback" => {
            perms.audio.get_or_insert_with(Default::default).playback = state;
        }
        "audio.recording" => {
            perms.audio.get_or_insert_with(Default::default).recording = state;
        }
        "process.limited_process" => {
            perms
                .process
                .get_or_insert_with(Default::default)
                .limited_process = state;
        }
        other => {
            return Err(VeyraError::Validation(format!(
                "unknown permission '{other}'"
            )))
        }
    }
    let _ = PermissionState::Deny;
    Ok(())
}
