//! `veyra-inspect` — inspect VAPP packages and repositories.

use std::path::PathBuf;

use clap::{Parser, Subcommand};

use veyra_core::error::{Result, VeyraError};
use veyra_package::Package;
use veyra_repository::{OciLayoutStore, RepositoryMetadata};
use veyra_security::{describe_permissions, evaluate_package_trust};

#[derive(Parser)]
#[command(name = "veyra-inspect", version, about = "Inspect Veyra packages and repositories")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Inspect a .vapp or .vapply package.
    Package {
        path: PathBuf,
        /// Trusted Ed25519 public key in hex.
        #[arg(long)]
        key: Vec<String>,
        /// Print the raw JSON manifest.
        #[arg(long)]
        json: bool,
    },
    /// Inspect a repository directory.
    Repo { path: PathBuf },
}

fn main() {
    let cli = Cli::parse();
    if let Err(err) = run(cli) {
        eprintln!("error [{}]: {err}", err.class());
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Commands::Package { path, key, json } => inspect_package(&path, &key, json),
        Commands::Repo { path } => inspect_repo(&path),
    }
}

fn inspect_package(path: &PathBuf, keys: &[String], json: bool) -> Result<()> {
    let package = Package::open(path)?;
    if json {
        println!("{}", package.manifest.to_json_pretty()?);
        return Ok(());
    }
    println!("id:            {}", package.descriptor.id);
    println!("name:          {}", package.manifest.name);
    println!("version:       {}", package.descriptor.version);
    println!("kind:          {:?}", package.descriptor.kind);
    println!("architecture:  {}", package.descriptor.architecture.join(", "));
    println!(
        "runtime:       {} {} ({:?})",
        package.manifest.runtime.id,
        package.manifest.runtime.version,
        package.manifest.runtime.mode
    );
    println!("layers:        {}", package.descriptor.layers.len());
    for layer in &package.descriptor.layers {
        println!("  - {} ({}, {} bytes)", layer.name, layer.path, layer.size);
    }
    println!("signatures:    {}", package.signatures.len());

    let trusted: Vec<_> = keys
        .iter()
        .map(|k| veyra_package::parse_verifying_key(k))
        .collect::<Result<Vec<_>>>()?;
    let report = evaluate_package_trust(&package, &trusted)?;
    println!("trust:         {:?}", report.decision);
    for reason in &report.reasons {
        println!("  - {reason}");
    }

    if let Some(perms) = &package.manifest.permissions {
        println!("permissions:");
        for line in describe_permissions(perms) {
            println!("  - {} [{}] {}", line.description, line.state, line.id);
        }
    }
    Ok(())
}

fn inspect_repo(path: &PathBuf) -> Result<()> {
    let store = OciLayoutStore::new(path.clone());
    let repo_bytes = store.read_metadata("repository.json")?;
    let meta = RepositoryMetadata::from_json(&repo_bytes)?;
    println!("name:          {}", meta.name);
    println!("type:          {}", meta.repo_type.as_str());
    if let Some(desc) = &meta.description {
        println!("description:   {desc}");
    }
    println!("priority:      {}", meta.priority.unwrap_or(50));
    let catalog_bytes = store.read_metadata("catalog.json")?;
    let catalog = veyra_repository::Catalog::from_json(&catalog_bytes)?;
    println!("applications:  {}", catalog.applications.len());
    for app in &catalog.applications {
        println!(
            "  - {} {} ({})",
            app.id,
            app.versions.join(", "),
            app.name
        );
    }
    let blobs = store.list_blobs()?;
    println!("blobs:         {}", blobs.len());
    Ok(())
}

#[allow(dead_code)]
fn _unused(_: VeyraError) {}
