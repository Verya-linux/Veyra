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
    /// Package files (.vapp or .vapply) to publish.
    packages: Vec<PathBuf>,
    /// Ed25519 signing key in hex (32 bytes). If omitted a new key is generated.
    #[arg(long)]
    key: Option<String>,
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

    let signing_key = match &cli.key {
        Some(hex_key) => veyra_package::parse_signing_key(hex_key)?,
        None => SigningKey::generate(&mut rand_core::OsRng),
    };
    let verifying_key = signing_key.verifying_key();
    let key_id = veyra_repository::Key::from_verifying_key(&verifying_key).key_id();
    println!("root key id: {key_id}");
    println!("root public key: {}", hex::encode(verifying_key.to_bytes()));

    let metadata = RepositoryMetadata {
        schema: veyra_repository::metadata::REPOSITORY_SCHEMA.to_string(),
        name: cli.name.clone(),
        repo_type,
        description: None,
        homepage: None,
        priority: Some(50),
        application_priority: None,
        tuf: None,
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
    println!("built repository at {}", root.display());
    Ok(())
}
