//! Runtime bundles: a distributable TAR + Zstandard archive containing a
//! Runtime descriptor and its module contents.
//!
//! Layout:
//!
//! ```text
//! runtime.json
//! modules/<module>/<files...>
//! ```

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::Path;

use veyra_core::error::{Result, VeyraError};

use crate::RuntimeDescriptor;

/// A Runtime bundle held in memory.
#[derive(Debug, Clone)]
pub struct RuntimeBundle {
    pub descriptor: RuntimeDescriptor,
    /// module name -> (relative path -> bytes)
    pub modules: BTreeMap<String, BTreeMap<String, Vec<u8>>>,
    /// module name -> (relative path -> unix mode)
    pub modes: BTreeMap<String, BTreeMap<String, u32>>,
}

impl RuntimeBundle {
    /// Build a bundle from a directory containing `runtime.json` and `modules/`.
    pub fn from_dir(dir: &Path) -> Result<Self> {
        let descriptor_path = dir.join("runtime.json");
        let descriptor_bytes = std::fs::read(&descriptor_path).map_err(|source| VeyraError::Io {
            path: descriptor_path.clone(),
            source,
        })?;
        let descriptor = RuntimeDescriptor::from_json(&descriptor_bytes)?;

        let mut modules: BTreeMap<String, BTreeMap<String, Vec<u8>>> = BTreeMap::new();
        let mut modes: BTreeMap<String, BTreeMap<String, u32>> = BTreeMap::new();
        let modules_dir = dir.join("modules");
        if modules_dir.is_dir() {
            for entry in std::fs::read_dir(&modules_dir).map_err(|source| VeyraError::Io {
                path: modules_dir.clone(),
                source,
            })? {
                let entry = entry.map_err(|e| VeyraError::Other(e.to_string()))?;
                if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    continue;
                }
                let module_name = entry.file_name().to_string_lossy().to_string();
                let mut files = BTreeMap::new();
                let mut module_modes = BTreeMap::new();
                collect_files(&entry.path(), &entry.path(), &mut files, &mut module_modes)?;
                modules.insert(module_name.clone(), files);
                modes.insert(module_name, module_modes);
            }
        }

        // Every declared module must be present in the bundle.
        for module in &descriptor.modules {
            if !modules.contains_key(module) {
                return Err(VeyraError::Validation(format!(
                    "bundle is missing declared module '{module}'"
                )));
            }
        }
        Ok(RuntimeBundle {
            descriptor,
            modules,
            modes,
        })
    }

    /// Parse a bundle from a TAR + Zstandard byte stream.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let decoder = zstd::stream::read::Decoder::new(bytes)
            .map_err(|e| VeyraError::InvalidCompression(e.to_string()))?;
        let mut archive = tar::Archive::new(decoder);
        let mut descriptor_bytes: Option<Vec<u8>> = None;
        let mut modules: BTreeMap<String, BTreeMap<String, Vec<u8>>> = BTreeMap::new();
        let mut modes: BTreeMap<String, BTreeMap<String, u32>> = BTreeMap::new();

        let entries = archive
            .entries()
            .map_err(|e| VeyraError::InvalidArchive(e.to_string()))?;
        for entry in entries {
            let mut entry = entry.map_err(|e| VeyraError::InvalidArchive(e.to_string()))?;
            let path = entry
                .path()
                .map_err(|e| VeyraError::InvalidArchive(e.to_string()))?
                .to_string_lossy()
                .replace('\\', "/");
            let path = path.trim_start_matches("./").to_string();
            if !entry.header().entry_type().is_file() {
                continue;
            }
            let mode = entry.header().mode().unwrap_or(0o644);
            let mut data = Vec::new();
            entry
                .read_to_end(&mut data)
                .map_err(|e| VeyraError::InvalidArchive(e.to_string()))?;
            if path == "runtime.json" {
                descriptor_bytes = Some(data);
            } else if let Some(rest) = path.strip_prefix("modules/") {
                let mut parts = rest.splitn(2, '/');
                let module = parts.next().unwrap_or_default().to_string();
                let rel = parts.next().unwrap_or_default().to_string();
                if module.is_empty() || rel.is_empty() {
                    continue;
                }
                modules.entry(module.clone()).or_default().insert(rel.clone(), data);
                modes.entry(module).or_default().insert(rel, mode);
            }
        }

        let descriptor_bytes = descriptor_bytes
            .ok_or_else(|| VeyraError::MissingEntry("runtime.json".to_string()))?;
        let descriptor = RuntimeDescriptor::from_json(&descriptor_bytes)?;
        for module in &descriptor.modules {
            if !modules.contains_key(module) {
                return Err(VeyraError::Validation(format!(
                    "bundle is missing declared module '{module}'"
                )));
            }
        }
        Ok(RuntimeBundle {
            descriptor,
            modules,
            modes,
        })
    }

    /// Serialize the bundle to a TAR + Zstandard byte stream.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        {
            let encoder = zstd::stream::write::Encoder::new(&mut out, 19)
                .map_err(|e| VeyraError::InvalidCompression(e.to_string()))?;
            let mut encoder = encoder;
            {
                let mut builder = tar::Builder::new(&mut encoder);

                let descriptor_json = self.descriptor.to_json_pretty()?;
                append_file(&mut builder, "runtime.json", descriptor_json.as_bytes(), 0o644)?;
                for (module, files) in &self.modules {
                    for (rel, data) in files {
                        let path = format!("modules/{module}/{rel}");
                        let mode = self
                            .modes
                            .get(module)
                            .and_then(|m| m.get(rel))
                            .copied()
                            .unwrap_or(0o644);
                        append_file(&mut builder, &path, data, mode)?;
                    }
                }
                builder
                    .finish()
                    .map_err(|e| VeyraError::InvalidArchive(e.to_string()))?;
            }
            encoder
                .finish()
                .map_err(|e| VeyraError::InvalidCompression(e.to_string()))?;
        }
        Ok(out)
    }

    /// Write the bundle to a file.
    pub fn write_to_file(&self, path: &Path) -> Result<()> {
        let bytes = self.to_bytes()?;
        std::fs::write(path, bytes).map_err(|source| VeyraError::Io {
            path: path.to_path_buf(),
            source,
        })
    }
}

fn append_file<W: Write>(
    builder: &mut tar::Builder<W>,
    path: &str,
    data: &[u8],
    mode: u32,
) -> Result<()> {
    let mut header = tar::Header::new_ustar();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_size(data.len() as u64);
    header.set_mode(mode);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    header
        .set_path(path)
        .map_err(|e| VeyraError::InvalidArchive(format!("path {path}: {e}")))?;
    header.set_cksum();
    builder
        .append(&header, data)
        .map_err(|e| VeyraError::InvalidArchive(e.to_string()))?;
    Ok(())
}

fn collect_files(
    root: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, Vec<u8>>,
    modes: &mut BTreeMap<String, u32>,
) -> Result<()> {
    for entry in std::fs::read_dir(dir).map_err(|source| VeyraError::Io {
        path: dir.to_path_buf(),
        source,
    })? {
        let entry = entry.map_err(|e| VeyraError::Other(e.to_string()))?;
        let path = entry.path();
        if path.is_dir() {
            collect_files(root, &path, out, modes)?;
        } else if path.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| VeyraError::Other(e.to_string()))?
                .to_string_lossy()
                .replace('\\', "/");
            let data = std::fs::read(&path).map_err(|source| VeyraError::Io {
                path: path.clone(),
                source,
            })?;
            let mode = file_mode(&path);
            out.insert(rel.clone(), data);
            modes.insert(rel, mode);
        }
    }
    Ok(())
}

#[cfg(unix)]
fn file_mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o7777)
        .unwrap_or(0o644)
}

#[cfg(not(unix))]
fn file_mode(path: &Path) -> u32 {
    // On non-unix hosts, treat files under bin/ or sbin/ as executable.
    let name = path.to_string_lossy().replace('\\', "/");
    if name.contains("/bin/") || name.contains("/sbin/") {
        0o755
    } else {
        0o644
    }
}
