//! Veyra developer SDK.
//!
//! Provides the project model (`veyra.toml`), manifest generation, package
//! building, signing-key generation, and inspection used by `veyra-builder`
//! and other developer tools.
//!
//! The SDK is a library on top of `veyra-core`, `veyra-manifest`,
//! `veyra-package`, and `veyra-runtime`; it does not add any new format rules.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use veyra_core::error::{Result, VeyraError};
use veyra_core::hash::sha256_bytes;
use veyra_manifest::permissions::{
    Access, AudioPermissions, DevicePermissions, DisplayPermissions, FilesystemGrant,
    IpcPermissions, NetworkPermissions, PermissionState, Permissions, ProcessPermissions,
};
use veyra_manifest::{
    ApplicationManifest, Desktop, Entrypoint, Execution, ExecutionMode, Metadata, RuntimeMode,
    RuntimeRequirement, Update,
};
use veyra_package::{
    make_layer_entry, Archive, BuildMetadata, Package, PackageDescriptor, PackageKind,
};

/// The `veyra.toml` project file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectFile {
    pub package: PackageSection,
    #[serde(default)]
    pub runtime: Option<RuntimeSection>,
    #[serde(default)]
    pub execution: Option<ExecutionSection>,
    #[serde(default)]
    pub entrypoint: Option<EntrypointSection>,
    #[serde(default)]
    pub permissions: Option<PermissionsSection>,
    #[serde(default)]
    pub metadata: Option<MetadataSection>,
    #[serde(default)]
    pub desktop: Option<DesktopSection>,
    #[serde(default)]
    pub update: Option<UpdateSection>,
    #[serde(default)]
    pub build: BuildSection,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageSection {
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub architecture: Vec<String>,
    #[serde(default)]
    pub kind: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeSection {
    pub id: String,
    pub version: String,
    #[serde(default = "default_runtime_mode")]
    pub mode: String,
    #[serde(default)]
    pub modules: Vec<String>,
    #[serde(default)]
    pub profile: Option<String>,
}

fn default_runtime_mode() -> String {
    "shared".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionSection {
    #[serde(default = "default_execution_mode")]
    pub default: String,
    #[serde(default)]
    pub supported: Vec<String>,
}

fn default_execution_mode() -> String {
    "sandbox".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntrypointSection {
    pub command: String,
    #[serde(default)]
    pub arguments: Vec<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermissionsSection {
    #[serde(default)]
    pub network: Option<NetworkSection>,
    #[serde(default)]
    pub filesystem: Vec<FilesystemSection>,
    #[serde(default)]
    pub display: Option<DisplaySection>,
    #[serde(default)]
    pub audio: Option<AudioSection>,
    #[serde(default)]
    pub devices: Option<DeviceSection>,
    #[serde(default)]
    pub ipc: Option<IpcSection>,
    #[serde(default)]
    pub process: Option<ProcessSection>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkSection {
    #[serde(default = "default_deny")]
    pub internet: String,
    #[serde(default = "default_deny")]
    pub local_network: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisplaySection {
    #[serde(default = "default_deny")]
    pub wayland: String,
    #[serde(default = "default_deny")]
    pub x11: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AudioSection {
    #[serde(default = "default_deny")]
    pub playback: String,
    #[serde(default = "default_deny")]
    pub recording: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceSection {
    #[serde(default = "default_deny")]
    pub camera: String,
    #[serde(default = "default_deny")]
    pub usb: String,
    #[serde(default = "default_deny")]
    pub gpu: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcSection {
    #[serde(default)]
    pub dbus: Vec<String>,
    #[serde(default)]
    pub unix_socket: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessSection {
    #[serde(default = "default_deny")]
    pub limited_process: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilesystemSection {
    pub path: String,
    #[serde(default)]
    pub access: Vec<String>,
    #[serde(default = "default_deny")]
    pub state: String,
}

fn default_deny() -> String {
    "deny".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetadataSection {
    #[serde(default)]
    pub homepage: Option<String>,
    #[serde(default)]
    pub license: Option<String>,
    #[serde(default)]
    pub maintainer: Option<String>,
    #[serde(default)]
    pub execution_reason: Option<String>,
    #[serde(default)]
    pub categories: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesktopSection {
    #[serde(default)]
    pub entry: Option<String>,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default)]
    pub mime_types: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateSection {
    #[serde(default)]
    pub policy: Option<String>,
    #[serde(default)]
    pub channel: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BuildSection {
    /// Glob-like include patterns relative to the project root.
    #[serde(default)]
    pub include: Vec<String>,
    /// Glob-like exclude patterns relative to the project root.
    #[serde(default)]
    pub exclude: Vec<String>,
    /// Extra files to copy into the package (source path -> package path).
    #[serde(default)]
    pub assets: BTreeMap<String, String>,
}

/// Options for building a package.
#[derive(Debug, Clone)]
pub struct BuildOptions {
    /// Override the package kind from `veyra.toml`.
    pub kind: Option<PackageKind>,
    /// Ed25519 signing key in hex (32 bytes). If absent the package is unsigned.
    pub signing_key_hex: Option<String>,
    /// Key identifier recorded in the signature file.
    pub key_id: String,
    /// Normalize timestamps and ownership for reproducible output.
    pub reproducible: bool,
    /// Zstandard compression level (1-22).
    pub zstd_level: i32,
}

impl Default for BuildOptions {
    fn default() -> Self {
        BuildOptions {
            kind: None,
            signing_key_hex: None,
            key_id: "veyra-builder".to_string(),
            reproducible: false,
            zstd_level: 19,
        }
    }
}

/// A built package together with its serialized bytes.
#[derive(Debug, Clone)]
pub struct BuiltPackage {
    pub package: Package,
    pub bytes: Vec<u8>,
    pub sha256: String,
}

/// A generated Ed25519 signing key pair.
#[derive(Debug, Clone)]
pub struct GeneratedKey {
    /// 32-byte secret key in lowercase hex.
    pub signing_key_hex: String,
    /// 32-byte public key in lowercase hex.
    pub verifying_key_hex: String,
    /// Key identifier (first 8 bytes of the public key, hex).
    pub key_id: String,
}

/// Load a `veyra.toml` project file from a directory.
pub fn load_project(dir: &Path) -> Result<ProjectFile> {
    let path = dir.join("veyra.toml");
    let text = std::fs::read_to_string(&path).map_err(|source| VeyraError::Io {
        path: path.clone(),
        source,
    })?;
    let project: ProjectFile = toml::from_str(&text)
        .map_err(|e| VeyraError::Validation(format!("invalid veyra.toml: {e}")))?;
    Ok(project)
}

/// Parse a permission state string.
pub fn parse_state(s: &str) -> Result<PermissionState> {
    match s {
        "allow" => Ok(PermissionState::Allow),
        "deny" => Ok(PermissionState::Deny),
        "ask" => Ok(PermissionState::Ask),
        other => Err(VeyraError::Validation(format!(
            "invalid permission state '{other}'; expected allow, deny, or ask"
        ))),
    }
}

/// Parse a filesystem access string.
pub fn parse_access(s: &str) -> Result<Access> {
    match s {
        "read" => Ok(Access::Read),
        "write" => Ok(Access::Write),
        "execute" => Ok(Access::Execute),
        other => Err(VeyraError::Validation(format!(
            "invalid filesystem access '{other}'; expected read, write, or execute"
        ))),
    }
}

/// Parse an execution mode string.
pub fn parse_execution_mode(s: &str) -> Result<ExecutionMode> {
    match s {
        "sandbox" => Ok(ExecutionMode::Sandbox),
        "portable" => Ok(ExecutionMode::Portable),
        other => Err(VeyraError::Validation(format!(
            "invalid execution mode '{other}'; expected sandbox or portable"
        ))),
    }
}

/// Parse a Runtime mode string.
pub fn parse_runtime_mode(s: &str) -> Result<RuntimeMode> {
    match s {
        "shared" => Ok(RuntimeMode::Shared),
        "bundled" => Ok(RuntimeMode::Bundled),
        "hybrid" => Ok(RuntimeMode::Hybrid),
        other => Err(VeyraError::Validation(format!(
            "invalid runtime mode '{other}'; expected shared, bundled, or hybrid"
        ))),
    }
}

/// Parse a package kind string.
pub fn parse_kind(s: &str) -> Result<PackageKind> {
    match s {
        "portable" => Ok(PackageKind::Portable),
        "installable" => Ok(PackageKind::Installable),
        other => Err(VeyraError::Validation(format!(
            "invalid package kind '{other}'; expected portable or installable"
        ))),
    }
}

/// Generate a new Ed25519 signing key pair.
pub fn generate_key() -> GeneratedKey {
    use ed25519_dalek::SigningKey;
    use rand_core::OsRng;

    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key = signing_key.verifying_key();
    GeneratedKey {
        signing_key_hex: hex::encode(signing_key.to_bytes()),
        verifying_key_hex: hex::encode(verifying_key.to_bytes()),
        key_id: veyra_package::key_id_for(&verifying_key),
    }
}

/// Build an application manifest from a project file.
pub fn build_manifest(project: &ProjectFile) -> Result<ApplicationManifest> {
    let pkg = &project.package;

    let runtime = match &project.runtime {
        Some(r) => RuntimeRequirement {
            id: r.id.clone(),
            version: r.version.clone(),
            mode: parse_runtime_mode(&r.mode)?,
            modules: if r.modules.is_empty() {
                None
            } else {
                Some(r.modules.clone())
            },
            profile: r.profile.clone(),
        },
        None => RuntimeRequirement {
            id: "org.veyra.Platform".to_string(),
            version: "1.0".to_string(),
            mode: RuntimeMode::Shared,
            modules: None,
            profile: None,
        },
    };

    let execution = match &project.execution {
        Some(e) => {
            let default = parse_execution_mode(&e.default)?;
            let supported = if e.supported.is_empty() {
                vec![default]
            } else {
                e.supported
                    .iter()
                    .map(|s| parse_execution_mode(s))
                    .collect::<Result<Vec<_>>>()?
            };
            Execution { default, supported }
        }
        None => Execution {
            default: ExecutionMode::Sandbox,
            supported: vec![ExecutionMode::Sandbox, ExecutionMode::Portable],
        },
    };

    let entrypoint = match &project.entrypoint {
        Some(ep) => Entrypoint {
            command: ep.command.clone(),
            arguments: if ep.arguments.is_empty() {
                None
            } else {
                Some(ep.arguments.clone())
            },
            name: ep.name.clone(),
            description: ep.description.clone(),
            permissions: None,
        },
        None => Entrypoint {
            command: "bin/app".to_string(),
            arguments: None,
            name: None,
            description: None,
            permissions: None,
        },
    };

    let permissions = match &project.permissions {
        Some(p) => {
            let network = p
                .network
                .as_ref()
                .map(|n| -> Result<NetworkPermissions> {
                    Ok(NetworkPermissions {
                        internet: parse_state(&n.internet)?,
                        local_network: parse_state(&n.local_network)?,
                    })
                })
                .transpose()?
                .unwrap_or_default();
            let display = p
                .display
                .as_ref()
                .map(|d| -> Result<DisplayPermissions> {
                    Ok(DisplayPermissions {
                        wayland: parse_state(&d.wayland)?,
                        x11: parse_state(&d.x11)?,
                    })
                })
                .transpose()?
                .unwrap_or_default();
            let audio = p
                .audio
                .as_ref()
                .map(|a| -> Result<AudioPermissions> {
                    Ok(AudioPermissions {
                        playback: parse_state(&a.playback)?,
                        recording: parse_state(&a.recording)?,
                    })
                })
                .transpose()?;
            let devices = p
                .devices
                .as_ref()
                .map(|d| -> Result<DevicePermissions> {
                    Ok(DevicePermissions {
                        camera: parse_state(&d.camera)?,
                        usb: parse_state(&d.usb)?,
                        gpu: parse_state(&d.gpu)?,
                    })
                })
                .transpose()?
                .unwrap_or_default();
            let ipc = p.ipc.as_ref().map(|i| IpcPermissions {
                dbus: i.dbus.clone(),
                unix_socket: i.unix_socket.clone(),
            });
            let process = p
                .process
                .as_ref()
                .map(|pr| -> Result<ProcessPermissions> {
                    Ok(ProcessPermissions {
                        limited_process: parse_state(&pr.limited_process)?,
                    })
                })
                .transpose()?;
            let filesystem = p
                .filesystem
                .iter()
                .map(|g| -> Result<FilesystemGrant> {
                    Ok(FilesystemGrant {
                        path: g.path.clone(),
                        access: g
                            .access
                            .iter()
                            .map(|a| parse_access(a))
                            .collect::<Result<Vec<_>>>()?,
                        state: parse_state(&g.state)?,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            Some(Permissions {
                schema: Some(veyra_manifest::permissions::SCHEMA.to_string()),
                network,
                filesystem,
                display,
                audio,
                devices,
                ipc,
                process,
            })
        }
        None => None,
    };

    let metadata = project.metadata.as_ref().map(|m| Metadata {
        homepage: m.homepage.clone(),
        license: m.license.clone(),
        maintainer: m.maintainer.clone(),
        execution_reason: m.execution_reason.clone(),
        categories: if m.categories.is_empty() {
            None
        } else {
            Some(m.categories.clone())
        },
        extra: Default::default(),
    });

    let desktop = project.desktop.as_ref().map(|d| Desktop {
        entry: d.entry.clone(),
        icon: d.icon.clone(),
        mime_types: if d.mime_types.is_empty() {
            None
        } else {
            Some(d.mime_types.clone())
        },
    });

    let update = project.update.as_ref().map(|u| Update {
        policy: u.policy.clone(),
        channel: u.channel.clone(),
    });

    let architecture = if pkg.architecture.is_empty() {
        vec!["x86_64".to_string()]
    } else {
        pkg.architecture.clone()
    };

    Ok(ApplicationManifest {
        schema: veyra_manifest::SCHEMA.to_string(),
        id: pkg.id.clone(),
        name: pkg.name.clone(),
        version: pkg.version.clone(),
        description: pkg.description.clone(),
        architecture,
        runtime,
        execution,
        entrypoint,
        entrypoints: None,
        permissions,
        metadata,
        desktop,
        update,
        resources: None,
        extra: Default::default(),
    })
}

/// Validate a project directory without building.
pub fn check_project(dir: &Path) -> Result<ApplicationManifest> {
    let project = load_project(dir)?;
    let manifest = build_manifest(&project)?;
    manifest.validate()?;
    Ok(manifest)
}

/// Collect the application files for a project into a layer archive.
pub fn collect_layer(dir: &Path, project: &ProjectFile) -> Result<Archive> {
    let mut layer = Archive::default();
    let include = &project.build.include;
    let exclude = &project.build.exclude;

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
        if rel == "veyra.toml" || rel.starts_with("target/") || rel.starts_with(".git/") {
            continue;
        }
        if !include.is_empty() && !include.iter().any(|p| glob_match(p, &rel)) {
            continue;
        }
        if exclude.iter().any(|p| glob_match(p, &rel)) {
            continue;
        }
        let data = std::fs::read(entry.path()).map_err(|source| VeyraError::Io {
            path: entry.path().to_path_buf(),
            source,
        })?;
        let mode = if rel.starts_with("bin/") { 0o755 } else { 0o644 };
        layer.insert_file(rel, data, mode);
    }

    // Extra assets.
    for (src, dst) in &project.build.assets {
        let src_path = dir.join(src);
        let data = std::fs::read(&src_path).map_err(|source| VeyraError::Io {
            path: src_path.clone(),
            source,
        })?;
        layer.insert_file(dst.clone(), data, 0o644);
    }

    if layer.entries.is_empty() {
        return Err(VeyraError::Validation(
            "no files matched the build include patterns".to_string(),
        ));
    }
    Ok(layer)
}

/// Build a package from a project directory.
pub fn build_project(dir: &Path, options: &BuildOptions) -> Result<BuiltPackage> {
    let project = load_project(dir)?;
    let manifest = build_manifest(&project)?;
    manifest.validate()?;

    let kind = match options.kind {
        Some(k) => k,
        None => match &project.package.kind {
            Some(k) => parse_kind(k)?,
            None => PackageKind::Portable,
        },
    };

    let layer = collect_layer(dir, &project)?;
    let mut layer_bytes = Vec::new();
    layer.write_zstd(&mut layer_bytes, options.zstd_level)?;
    let layer_entry = make_layer_entry("application", "layers/application.tar.zst", &layer_bytes);

    let timestamp = if options.reproducible {
        Some("1970-01-01T00:00:00Z".to_string())
    } else {
        Some(veyra_core::time::now_rfc3339())
    };

    let descriptor = PackageDescriptor {
        schema: veyra_package::PACKAGE_SCHEMA.to_string(),
        kind,
        id: manifest.id.clone(),
        version: manifest.version.clone(),
        architecture: manifest.architecture.clone(),
        created: timestamp.clone(),
        build: Some(BuildMetadata {
            builder: Some(format!("veyra-sdk {}", env!("CARGO_PKG_VERSION"))),
            built_at: timestamp,
            source: None,
            revision: None,
            zstd_level: Some(options.zstd_level),
            reproducible: Some(options.reproducible),
            attestation: None,
            extra: Default::default(),
        }),
        validity: None,
        layers: vec![layer_entry],
        extra: Default::default(),
    };

    let mut files = BTreeMap::new();
    files.insert("layers/application.tar.zst".to_string(), layer_bytes);
    if let Some(perms) = &manifest.permissions {
        let json = serde_json::to_string_pretty(perms)
            .map_err(|e| VeyraError::Other(e.to_string()))?;
        files.insert("metadata/permissions.json".to_string(), json.into_bytes());
    }

    let mut package = Package::build(descriptor, manifest, files)?;

    if let Some(hex_key) = &options.signing_key_hex {
        let signing_key = veyra_package::parse_signing_key(hex_key)?;
        package = package.sign(
            &signing_key,
            &options.key_id,
            Some(veyra_core::time::now_rfc3339()),
        )?;
    }

    let bytes = package.to_bytes()?;
    let sha256 = sha256_bytes(&bytes);
    Ok(BuiltPackage {
        package,
        bytes,
        sha256,
    })
}

/// Write a built package to a path.
pub fn write_package(built: &BuiltPackage, path: &Path) -> Result<()> {
    std::fs::write(path, &built.bytes).map_err(|source| VeyraError::Io {
        path: path.to_path_buf(),
        source,
    })
}

/// Default output file name for a built package.
pub fn default_output_name(package: &Package) -> String {
    format!(
        "{}-{}.{}",
        package.descriptor.id,
        package.descriptor.version,
        package.descriptor.kind.extension()
    )
}

/// Summary of a package for inspection.
#[derive(Debug, Clone)]
pub struct PackageSummary {
    pub id: String,
    pub name: String,
    pub version: String,
    pub kind: PackageKind,
    pub architectures: Vec<String>,
    pub layers: usize,
    pub signatures: usize,
    pub files: Vec<String>,
}

/// Inspect a package file.
pub fn inspect_package(path: &Path) -> Result<PackageSummary> {
    let pkg = Package::open(path)?;
    let content = pkg.extract_layers()?;
    Ok(PackageSummary {
        id: pkg.descriptor.id.clone(),
        name: pkg.manifest.name.clone(),
        version: pkg.descriptor.version.clone(),
        kind: pkg.descriptor.kind,
        architectures: pkg.descriptor.architecture.clone(),
        layers: pkg.descriptor.layers.len(),
        signatures: pkg.signatures.len(),
        files: content.files.keys().cloned().collect(),
    })
}

/// Simple glob matcher supporting `*`, `**`, and `?`.
pub fn glob_match(pattern: &str, path: &str) -> bool {
    let pat: Vec<&str> = pattern.split('/').collect();
    let segs: Vec<&str> = path.split('/').collect();
    match_segments(&pat, &segs)
}

fn match_segments(pat: &[&str], segs: &[&str]) -> bool {
    if pat.is_empty() {
        return segs.is_empty();
    }
    if pat[0] == "**" {
        // `**` matches zero or more segments.
        if match_segments(&pat[1..], segs) {
            return true;
        }
        if !segs.is_empty() {
            return match_segments(pat, &segs[1..]);
        }
        return false;
    }
    if segs.is_empty() {
        return false;
    }
    if match_segment(pat[0], segs[0]) {
        match_segments(&pat[1..], &segs[1..])
    } else {
        false
    }
}

fn match_segment(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut dp = vec![vec![false; t.len() + 1]; p.len() + 1];
    dp[0][0] = true;
    for i in 0..p.len() {
        if p[i] == '*' {
            dp[i + 1][0] = dp[i][0];
        }
        for j in 0..t.len() {
            if p[i] == '*' {
                dp[i + 1][j + 1] = dp[i][j + 1] || dp[i + 1][j];
            } else if p[i] == '?' || p[i] == t[j] {
                dp[i + 1][j + 1] = dp[i][j];
            }
        }
    }
    dp[p.len()][t.len()]
}

/// Create a starter `veyra.toml` in a directory.
pub fn init_project(
    dir: &Path,
    id: &str,
    name: &str,
    version: &str,
    entrypoint: &str,
) -> Result<PathBuf> {
    std::fs::create_dir_all(dir).map_err(|source| VeyraError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    let toml = format!(
        r#"[package]
id = "{id}"
name = "{name}"
version = "{version}"
description = "{name}"
architecture = ["x86_64", "aarch64"]
kind = "portable"

[runtime]
id = "org.veyra.Platform"
version = "1.0"
mode = "shared"

[execution]
default = "sandbox"
supported = ["sandbox", "portable"]

[entrypoint]
command = "{entrypoint}"

[permissions]
network = {{ internet = "deny", local_network = "deny" }}
display = {{ wayland = "ask", x11 = "ask" }}
devices = {{ camera = "deny", usb = "deny", gpu = "deny" }}

[metadata]
license = "Apache-2.0"
categories = ["Utility"]

[build]
include = ["bin/**", "share/**"]
exclude = ["*.md"]
"#
    );
    let path = dir.join("veyra.toml");
    std::fs::write(&path, toml).map_err(|source| VeyraError::Io {
        path: path.clone(),
        source,
    })?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_matching() {
        assert!(glob_match("bin/**", "bin/app"));
        assert!(glob_match("bin/**", "bin/sub/app"));
        assert!(glob_match("*.md", "README.md"));
        assert!(!glob_match("*.md", "docs/README.md"));
        assert!(glob_match("**/*.md", "docs/README.md"));
        assert!(glob_match("share/*.txt", "share/a.txt"));
        assert!(!glob_match("share/*.txt", "share/sub/a.txt"));
    }

    #[test]
    fn init_check_and_build_project() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("app");
        init_project(&dir, "org.example.Demo", "Demo", "1.0.0", "bin/demo").unwrap();
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        std::fs::write(dir.join("bin/demo"), b"#!/bin/sh\necho demo\n").unwrap();

        let manifest = check_project(&dir).unwrap();
        assert_eq!(manifest.id, "org.example.Demo");

        let built = build_project(&dir, &BuildOptions::default()).unwrap();
        assert_eq!(built.package.descriptor.id, "org.example.Demo");
        assert_eq!(built.package.descriptor.kind, PackageKind::Portable);
        assert_eq!(built.sha256, sha256_bytes(&built.bytes));

        // The built bytes parse back as a valid package.
        let reparsed = Package::from_bytes(&built.bytes, Some("vapp")).unwrap();
        assert_eq!(reparsed.descriptor.id, "org.example.Demo");
    }

    #[test]
    fn build_signed_installable_package() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("app");
        init_project(&dir, "org.example.Demo", "Demo", "1.0.0", "bin/demo").unwrap();
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        std::fs::write(dir.join("bin/demo"), b"#!/bin/sh\necho demo\n").unwrap();

        let key = generate_key();
        let options = BuildOptions {
            kind: Some(PackageKind::Installable),
            signing_key_hex: Some(key.signing_key_hex.clone()),
            key_id: key.key_id.clone(),
            ..Default::default()
        };
        let built = build_project(&dir, &options).unwrap();
        assert_eq!(built.package.descriptor.kind, PackageKind::Installable);
        assert_eq!(built.package.signatures.len(), 1);

        let verifying = veyra_package::parse_verifying_key(&key.verifying_key_hex).unwrap();
        let status = built.package.verify_signatures(&[verifying]).unwrap();
        assert_eq!(
            status,
            veyra_package::SignatureStatus::Verified {
                key_id: key.key_id.clone()
            }
        );
    }

    #[test]
    fn reproducible_builds_are_byte_identical() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("app");
        init_project(&dir, "org.example.Demo", "Demo", "1.0.0", "bin/demo").unwrap();
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        std::fs::write(dir.join("bin/demo"), b"#!/bin/sh\necho demo\n").unwrap();

        let options = BuildOptions {
            reproducible: true,
            ..Default::default()
        };
        let a = build_project(&dir, &options).unwrap();
        let b = build_project(&dir, &options).unwrap();
        assert_eq!(a.bytes, b.bytes);
    }
}
