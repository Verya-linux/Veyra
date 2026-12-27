//! `veyra-repo-build` — build a local Veyra repository from packages.

use std::path::PathBuf;

use clap::Parser;
use ed25519_dalek::SigningKey;

use veyra_core::error::{Result, VeyraError};
use veyra_package::Package;
use veyra_repository::{
    PublishPackage, RepositoryBuilder, RepositoryMetadata, RepositoryType,
};

#[derive(Parser)]
#[command(name = "veyra-repo-build", version, about = "Build a Veyra repository")]
struct Cli {
    /// Output repository directory.
    #[arg(long)]
    output: PathBuf,
    /// Repository name.
    #[arg(long, default_value = "local")]
    name: String,
    /// Repository type: official, community, private, or local.
    #[arg(long, default_value = "local")]
    repo_type: String,
    /// Human-readable repository description.
    #[arg(long)]
    description: Option<String>,
    /// Repository homepage URL.
    #[arg(long)]
    homepage: Option<String>,
    /// Default priority (0-100).
    #[arg(long, default_value_t = 50)]
    priority: u8,
    /// Package files (.vapp or .vapply) to publish.
    packages: Vec<PathBuf>,
    /// Ed25519 signing key in hex (32 bytes). If omitted a new key is generated.
    #[arg(long)]
    key: Option<String>,
    /// Read the signing key from a file instead of the command line.
    #[arg(long)]
    key_file: Option<PathBuf>,
    /// Copy the website directory into the repository output.
    #[arg(long)]
    website: Option<PathBuf>,
    /// Base URL of the published repository (used to fill `tuf.root`).
    #[arg(long)]
    base_url: Option<String>,
}

fn main() {
    let cli = Cli::parse();
    if let Err(err) = run(cli) {
        eprintln!("error [{}]: {err}", err.class());
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<()> {
    let repo_type = match cli.repo_type.as_str() {
        "official" => RepositoryType::Official,
        "community" => RepositoryType::Community,
        "private" => RepositoryType::Private,
        "local" => RepositoryType::Local,
        other => {
            return Err(VeyraError::Validation(format!(
                "unknown repository type '{other}'"
            )))
        }
    };

    let key_hex = match (&cli.key, &cli.key_file) {
        (Some(hex_key), _) => Some(hex_key.clone()),
        (None, Some(path)) => Some(
            std::fs::read_to_string(path)
                .map_err(|source| VeyraError::Io {
                    path: path.clone(),
                    source,
                })?
                .trim()
                .to_string(),
        ),
        (None, None) => None,
    };

    let signing_key = match key_hex {
        Some(hex_key) => veyra_package::parse_signing_key(&hex_key)?,
        None => SigningKey::generate(&mut rand_core::OsRng),
    };
    let verifying_key = signing_key.verifying_key();
    let key_id = veyra_repository::Key::from_verifying_key(&verifying_key).key_id();
    println!("root key id: {key_id}");
    println!("root public key: {}", hex::encode(verifying_key.to_bytes()));

    let tuf = cli.base_url.as_ref().map(|base| {
        let base = base.trim_end_matches('/');
        veyra_repository::metadata::TufLocation {
            root: format!("{base}/veyra/tuf/root.json"),
            mirrors: Vec::new(),
        }
    });

    let metadata = RepositoryMetadata {
        schema: veyra_repository::metadata::REPOSITORY_SCHEMA.to_string(),
        name: cli.name.clone(),
        repo_type,
        description: cli.description.clone(),
        homepage: cli.homepage.clone(),
        priority: Some(cli.priority),
        application_priority: None,
        tuf,
        federation: None,
        extra: Default::default(),
    };

    let mut builder = RepositoryBuilder::new(cli.output.clone(), metadata, signing_key);
    for path in &cli.packages {
        let bytes = std::fs::read(path).map_err(|source| VeyraError::Io {
            path: path.clone(),
            source,
        })?;
        let package = Package::open(path)?;
        builder.add_package(PublishPackage::from_package(&package, bytes));
    }
    let root = builder.build()?;

    if let Some(website) = &cli.website {
        copy_dir(website, &root)?;
        println!("copied website from {}", website.display());
    }

    println!("built repository at {}", root.display());
    Ok(())
}

fn copy_dir(src: &std::path::Path, dst: &std::path::Path) -> Result<()> {
    for entry in std::fs::read_dir(src).map_err(|source| VeyraError::Io {
        path: src.to_path_buf(),
        source,
    })? {
        let entry = entry.map_err(|e| VeyraError::Other(e.to_string()))?;
        let path = entry.path();
        let target = dst.join(entry.file_name());
        if path.is_dir() {
            std::fs::create_dir_all(&target).map_err(|source| VeyraError::Io {
                path: target.clone(),
                source,
            })?;
            copy_dir(&path, &target)?;
        } else {
            std::fs::copy(&path, &target).map_err(|source| VeyraError::Io {
                path: target,
                source,
            })?;
        }
    }
    Ok(())
}
