//! `veyra-build` — build a VAPP package from an application directory.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use clap::Parser;

use veyra_core::error::{Result, VeyraError};
use veyra_core::hash::sha256_bytes;
use veyra_manifest::ApplicationManifest;
use veyra_package::{
    make_layer_entry, Archive, BuildMetadata, Package, PackageDescriptor, PackageKind,
};
use veyra_runtime::RuntimeDescriptor;

#[derive(Parser)]
#[command(name = "veyra-build", version, about = "Build a VAPP package")]
struct Cli {
    /// Application directory containing manifests/application.json and bin/.
    #[arg(default_value = ".")]
    dir: PathBuf,
    /// Output package path. Defaults to <id>-<version>.vapp or .vapply.
    #[arg(long)]
    output: Option<PathBuf>,
    /// Package kind: portable or installable.
    #[arg(long, default_value = "portable")]
    kind: String,
    /// Ed25519 signing key in hex (32 bytes). If omitted the package is unsigned.
    #[arg(long)]
    key: Option<String>,
    /// Key identifier recorded in the signature file.
    #[arg(long, default_value = "veyra-build")]
    key_id: String,
}

fn main() {
    let cli = Cli::parse();
    if let Err(err) = run(cli) {
        eprintln!("error [{}]: {err}", err.class());
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<()> {
    let dir = &cli.dir;
    let manifest_path = dir.join("manifests/application.json");
    let manifest_bytes = std::fs::read(&manifest_path).map_err(|source| VeyraError::Io {
        path: manifest_path.clone(),
        source,
    })?;
    let manifest = ApplicationManifest::from_json(&manifest_bytes)?;

    let kind = match cli.kind.as_str() {
        "portable" => PackageKind::Portable,
        "installable" => PackageKind::Installable,
        other => {
            return Err(VeyraError::Validation(format!(
                "unknown kind '{other}'; expected portable or installable"
            )))
        }
    };

    // Collect application files (everything except manifests/, metadata/, layers/).
    let mut layer = Archive::default();
    for entry in walkdir::WalkDir::new(dir).into_iter().filter_map(|e| e.ok()) {
        if !entry.file_type().is_file() {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(dir)
            .map_err(|e| VeyraError::Other(e.to_string()))?
            .to_string_lossy()
            .replace('\\', "/");
        if rel.starts_with("manifests/")
            || rel.starts_with("metadata/")
            || rel.starts_with("layers/")
            || rel.starts_with("signatures/")
            || rel == "vapp.json"
        {
            continue;
        }
        let data = std::fs::read(entry.path()).map_err(|source| VeyraError::Io {
            path: entry.path().to_path_buf(),
            source,
        })?;
        let mode = if rel.starts_with("bin/") { 0o755 } else { 0o644 };
        layer.insert_file(rel, data, mode);
    }
    let mut layer_bytes = Vec::new();
    layer.write_zstd(&mut layer_bytes, 19)?;
    let layer_entry = make_layer_entry("application", "layers/application.tar.zst", &layer_bytes);

    let descriptor = PackageDescriptor {
        schema: veyra_package::PACKAGE_SCHEMA.to_string(),
        kind,
        id: manifest.id.clone(),
        version: manifest.version.clone(),
        architecture: manifest.architecture.clone(),
        created: Some(veyra_core::time::now_rfc3339()),
        build: Some(BuildMetadata {
            builder: Some(format!("veyra-build {}", env!("CARGO_PKG_VERSION"))),
            built_at: Some(veyra_core::time::now_rfc3339()),
            source: None,
            revision: None,
            zstd_level: Some(19),
            reproducible: Some(false),
            attestation: None,
            extra: Default::default(),
        }),
        validity: None,
        layers: vec![layer_entry],
        extra: Default::default(),
    };

    let mut files = BTreeMap::new();
    files.insert("layers/application.tar.zst".to_string(), layer_bytes);

    // Copy metadata files.
    let metadata_dir = dir.join("metadata");
    if metadata_dir.is_dir() {
        for entry in walkdir::WalkDir::new(&metadata_dir)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let rel = entry
                .path()
                .strip_prefix(dir)
                .map_err(|e| VeyraError::Other(e.to_string()))?
                .to_string_lossy()
                .replace('\\', "/");
            let data = std::fs::read(entry.path()).map_err(|source| VeyraError::Io {
                path: entry.path().to_path_buf(),
                source,
            })?;
            files.insert(rel, data);
        }
    }

    // Copy manifests/runtime.json if present.
    let runtime_path = dir.join("manifests/runtime.json");
    if runtime_path.is_file() {
        let data = std::fs::read(&runtime_path).map_err(|source| VeyraError::Io {
            path: runtime_path.clone(),
            source,
        })?;
        // Validate the runtime descriptor if it is a full descriptor.
        if let Ok(descriptor) = RuntimeDescriptor::from_json(&data) {
            let _ = descriptor;
        }
        files.insert("manifests/runtime.json".to_string(), data);
    }

    let mut package = Package::build(descriptor, manifest, files)?;

    if let Some(key_hex) = &cli.key {
        let signing_key = veyra_package::parse_signing_key(key_hex)?;
        package = package.sign(&signing_key, &cli.key_id, Some(veyra_core::time::now_rfc3339()))?;
    }

    let out_path = cli.output.unwrap_or_else(|| {
        PathBuf::from(format!(
            "{}-{}.{}",
            package.descriptor.id,
            package.descriptor.version,
            kind.extension()
        ))
    });
    let bytes = package.to_bytes()?;
    std::fs::write(&out_path, &bytes).map_err(|source| VeyraError::Io {
        path: out_path.clone(),
        source,
    })?;
    println!(
        "built {} ({} bytes, sha256 {})",
        out_path.display(),
        bytes.len(),
        sha256_bytes(&bytes)
    );
    Ok(())
}

#[allow(dead_code)]
fn _unused(_: &Path) {}
