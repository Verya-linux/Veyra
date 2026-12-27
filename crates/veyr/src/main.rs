//! `veyr` — the Veyra package manager CLI.

use std::path::{Path, PathBuf};
use std::process::Command;

use clap::{Parser, Subcommand};

use veyra_core::error::{Result, VeyraError};
use veyra_core::hash::sha256_file;
use veyra_core::Scope;
use veyra_package::{Package, PackageKind, SignatureStatus};
use veyra_storage::{InstalledApp, Storage};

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
    /// Install an application from a .vapply file.
    Install {
        /// Path to the package file.
        package: PathBuf,
        /// Allow installing an unsigned package.
        #[arg(long)]
        allow_unsigned: bool,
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
    /// Repository management (not implemented in v0.1).
    Repo {
        #[command(subcommand)]
        command: RepoCommands,
    },
    /// Search repositories (not implemented in v0.1).
    Search { query: String },
    /// Update an application (not implemented in v0.1).
    Update { id: String },
    /// Update all applications (not implemented in v0.1).
    Upgrade,
}

#[derive(Subcommand)]
enum RuntimeCommands {
    List,
    Info { id: String },
    Install { id: String },
    Remove { id: String },
}

#[derive(Subcommand)]
enum RepoCommands {
    List,
    Add { url: String },
    Remove { name: String },
    Refresh,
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
        } => cmd_install(scope, &package, allow_unsigned),
        Commands::Remove { id } => cmd_remove(scope, &id),
        Commands::Run {
            target,
            mode,
            entrypoint,
            args,
        } => cmd_run(scope, &target, mode.as_deref(), entrypoint.as_deref(), &args),
        Commands::Info { target } => cmd_info(scope, &target),
        Commands::List => cmd_list(scope),
        Commands::Verify { target, key } => cmd_verify(scope, &target, &key),
        Commands::Rollback { id } => cmd_rollback(scope, &id),
        Commands::Gc => cmd_gc(scope),
        Commands::Convert { input, to, output } => cmd_convert(&input, &to, output.as_deref()),
        Commands::Runtime { command } => cmd_runtime(scope, command),
        Commands::Repo { command } => cmd_repo(command),
        Commands::Search { query } => Err(VeyraError::Other(format!(
            "search is not implemented in v0.1 (query: {query})"
        ))),
        Commands::Update { id } => Err(VeyraError::Other(format!(
            "update is not implemented in v0.1 (application: {id})"
        ))),
        Commands::Upgrade => Err(VeyraError::Other(
            "upgrade is not implemented in v0.1".to_string(),
        )),
    }
}

fn cmd_install(scope: Scope, path: &Path, allow_unsigned: bool) -> Result<()> {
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
    entrypoint: Option<&str>,
    args: &[String],
) -> Result<()> {
    let path = Path::new(target);
    if path.is_file() {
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
        }
        let ep = package.manifest.select_entrypoint(entrypoint)?;
        let command = temp.path().join(&ep.command);
        return execute(&command, args, &package.manifest.id, &package.manifest.version, mode);
    }

    let app = InstalledApp::new(scope);
    let deployment = app.current_deployment(target)?;
    let manifest_path = deployment.dir.join("application.json");
    let manifest_bytes = std::fs::read(&manifest_path).map_err(|e| VeyraError::Io {
        path: manifest_path.clone(),
        source: e,
    })?;
    let manifest = veyra_manifest::ApplicationManifest::from_json(&manifest_bytes)?;
    let ep = manifest.select_entrypoint(entrypoint)?;
    let command = deployment.root().join(&ep.command);
    execute(&command, args, &manifest.id, &manifest.version, mode)
}

fn execute(
    command: &Path,
    args: &[String],
    id: &str,
    version: &str,
    mode: Option<&str>,
) -> Result<()> {
    if !command.is_file() {
        return Err(VeyraError::AppNotFound(format!(
            "entrypoint not found: {}",
            command.display()
        )));
    }
    let effective_mode = mode.unwrap_or("sandbox");
    if effective_mode == "sandbox" {
        // Sandbox execution is implemented in Phase 4. Report the security
        // state explicitly instead of silently ignoring the request.
        eprintln!(
            "warning: sandbox mechanisms are unavailable on this host; running {id} {version} unconfined"
        );
    }
    let status = Command::new(command)
        .args(args)
        .status()
        .map_err(|e| VeyraError::Other(format!("failed to execute {}: {e}", command.display())))?;
    if !status.success() {
        std::process::exit(status.code().unwrap_or(1));
    }
    Ok(())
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
    let storage = Storage::new(scope);
    match command {
        RuntimeCommands::List => {
            let dir = storage.runtimes_dir();
            if !dir.is_dir() {
                println!("no runtimes installed");
                return Ok(());
            }
            let mut found = false;
            for entry in std::fs::read_dir(&dir).map_err(|e| VeyraError::Other(e.to_string()))? {
                let entry = entry.map_err(|e| VeyraError::Other(e.to_string()))?;
                let id = entry.file_name().to_string_lossy().to_string();
                if let Ok(versions) = std::fs::read_dir(entry.path()) {
                    for v in versions.flatten() {
                        let name = v.file_name().to_string_lossy().to_string();
                        if name.starts_with('.') || name == "current" {
                            continue;
                        }
                        println!("{id} {name}");
                        found = true;
                    }
                }
            }
            if !found {
                println!("no runtimes installed");
            }
            Ok(())
        }
        RuntimeCommands::Info { id } => {
            let dir = storage.runtimes_dir().join(&id);
            if !dir.is_dir() {
                return Err(VeyraError::RuntimeError(format!(
                    "runtime '{id}' is not installed"
                )));
            }
            println!("runtime: {id}");
            for entry in std::fs::read_dir(&dir).map_err(|e| VeyraError::Other(e.to_string()))? {
                let entry = entry.map_err(|e| VeyraError::Other(e.to_string()))?;
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with('.') || name == "current" {
                    continue;
                }
                println!("version: {name}");
            }
            Ok(())
        }
        RuntimeCommands::Install { id } => Err(VeyraError::Other(format!(
            "runtime install is not implemented in v0.1 (runtime: {id})"
        ))),
        RuntimeCommands::Remove { id } => Err(VeyraError::Other(format!(
            "runtime remove is not implemented in v0.1 (runtime: {id})"
        ))),
    }
}

fn cmd_repo(command: RepoCommands) -> Result<()> {
    match command {
        RepoCommands::List => {
            println!("no repositories configured");
            Ok(())
        }
        RepoCommands::Add { url } => Err(VeyraError::Other(format!(
            "repo add is not implemented in v0.1 (url: {url})"
        ))),
        RepoCommands::Remove { name } => Err(VeyraError::Other(format!(
            "repo remove is not implemented in v0.1 (name: {name})"
        ))),
        RepoCommands::Refresh => Err(VeyraError::Other(
            "repo refresh is not implemented in v0.1".to_string(),
        )),
    }
}
