//! TAR + Zstandard archive helpers.
//!
//! VAPP packages and layers are PAX TAR archives compressed with Zstandard
//! (`package-format.md` Section 3.1). This module provides deterministic
//! writing and strict reading.

use std::collections::BTreeMap;
use std::io::{Read, Write};

use veyra_core::error::{Result, VeyraError};

/// A single entry read from a TAR archive.
#[derive(Debug, Clone)]
pub struct ArchiveEntry {
    pub path: String,
    pub data: Vec<u8>,
    pub mode: u32,
    pub kind: EntryKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryKind {
    Regular,
    Directory,
    Symlink { target: String },
    Other(String),
}

/// A TAR archive held in memory, keyed by path.
#[derive(Debug, Clone, Default)]
pub struct Archive {
    pub entries: BTreeMap<String, ArchiveEntry>,
}

impl Archive {
    /// Read a PAX TAR archive from a reader.
    pub fn read<R: Read>(reader: R) -> Result<Self> {
        let mut archive = tar::Archive::new(reader);
        let mut entries = BTreeMap::new();
        let iter = archive
            .entries()
            .map_err(|e| VeyraError::InvalidArchive(e.to_string()))?;
        for entry in iter {
            let mut entry = entry.map_err(|e| VeyraError::InvalidArchive(e.to_string()))?;
            let path = entry
                .path()
                .map_err(|e| VeyraError::InvalidArchive(e.to_string()))?
                .to_string_lossy()
                .replace('\\', "/");
            let path = path.trim_start_matches("./").to_string();
            if path.is_empty() || path == "." {
                continue;
            }
            let mode = entry.header().mode().unwrap_or(0o644);
            let entry_type = entry.header().entry_type();
            let kind = if entry_type.is_file() {
                EntryKind::Regular
            } else if entry_type.is_dir() {
                EntryKind::Directory
            } else if entry_type.is_symlink() {
                let target = entry
                    .link_name()
                    .map_err(|e| VeyraError::InvalidArchive(e.to_string()))?
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_default();
                EntryKind::Symlink { target }
            } else {
                EntryKind::Other(format!("{entry_type:?}"))
            };
            let mut data = Vec::new();
            if matches!(kind, EntryKind::Regular) {
                entry
                    .read_to_end(&mut data)
                    .map_err(|e| VeyraError::InvalidArchive(e.to_string()))?;
            }
            entries.insert(
                path.clone(),
                ArchiveEntry {
                    path,
                    data,
                    mode,
                    kind,
                },
            );
        }
        Ok(Archive { entries })
    }

    /// Read a Zstandard-compressed TAR archive from a reader.
    pub fn read_zstd<R: Read>(reader: R) -> Result<Self> {
        let decoder = zstd::stream::read::Decoder::new(reader)
            .map_err(|e| VeyraError::InvalidCompression(e.to_string()))?;
        Self::read(decoder)
    }

    /// Write this archive as a deterministic PAX TAR to a writer.
    pub fn write<W: Write>(&self, writer: W) -> Result<()> {
        let mut builder = tar::Builder::new(writer);
        for entry in self.entries.values() {
            append_entry(&mut builder, entry)?;
        }
        builder
            .finish()
            .map_err(|e| VeyraError::InvalidArchive(e.to_string()))?;
        Ok(())
    }

    /// Write this archive as a deterministic Zstandard-compressed PAX TAR.
    pub fn write_zstd<W: Write>(&self, writer: W, level: i32) -> Result<()> {
        let encoder = zstd::stream::write::Encoder::new(writer, level)
            .map_err(|e| VeyraError::InvalidCompression(e.to_string()))?;
        let mut encoder = encoder;
        self.write(&mut encoder)?;
        encoder
            .finish()
            .map_err(|e| VeyraError::InvalidCompression(e.to_string()))?;
        Ok(())
    }

    /// Insert a regular file.
    pub fn insert_file(&mut self, path: impl Into<String>, data: Vec<u8>, mode: u32) {
        let path = path.into();
        self.entries.insert(
            path.clone(),
            ArchiveEntry {
                path,
                data,
                mode,
                kind: EntryKind::Regular,
            },
        );
    }

    /// Insert a symbolic link.
    pub fn insert_symlink(&mut self, path: impl Into<String>, target: impl Into<String>) {
        let path = path.into();
        self.entries.insert(
            path.clone(),
            ArchiveEntry {
                path,
                data: Vec::new(),
                mode: 0o777,
                kind: EntryKind::Symlink {
                    target: target.into(),
                },
            },
        );
    }

    /// Get a regular file's bytes.
    pub fn get(&self, path: &str) -> Option<&[u8]> {
        self.entries
            .get(path)
            .filter(|e| matches!(e.kind, EntryKind::Regular))
            .map(|e| e.data.as_slice())
    }
}

fn append_entry<W: Write>(builder: &mut tar::Builder<W>, entry: &ArchiveEntry) -> Result<()> {
    let mut header = tar::Header::new_ustar();
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    let _ = header.set_username("");
    let _ = header.set_groupname("");

    match &entry.kind {
        EntryKind::Regular => {
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(entry.data.len() as u64);
            header.set_mode(entry.mode);
            append_with_path(builder, &mut header, &entry.path, &entry.data)?;
        }
        EntryKind::Directory => {
            header.set_entry_type(tar::EntryType::Directory);
            header.set_size(0);
            header.set_mode(entry.mode);
            let dir_path = if entry.path.ends_with('/') {
                entry.path.clone()
            } else {
                format!("{}/", entry.path)
            };
            append_with_path(builder, &mut header, &dir_path, &[])?;
        }
        EntryKind::Symlink { target } => {
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_mode(0o777);
            let placeholder = short_placeholder(&entry.path);
            let _ = header.set_path(&placeholder);
            let mut pax: Vec<(&str, &[u8])> = vec![("path", entry.path.as_bytes())];
            if target.len() > 100 {
                pax.push(("linkpath", target.as_bytes()));
            } else {
                let _ = header.set_link_name(target);
            }
            header.set_cksum();
            builder
                .append_pax_extensions(pax)
                .map_err(|e| VeyraError::InvalidArchive(e.to_string()))?;
            builder
                .append(&header, &[][..])
                .map_err(|e| VeyraError::InvalidArchive(e.to_string()))?;
        }
        EntryKind::Other(kind) => {
            return Err(VeyraError::UnsafeEntry(format!(
                "unsupported entry type {kind} for {}",
                entry.path
            )));
        }
    }
    Ok(())
}

fn append_with_path<W: Write>(
    builder: &mut tar::Builder<W>,
    header: &mut tar::Header,
    path: &str,
    data: &[u8],
) -> Result<()> {
    if header.set_path(path).is_ok() {
        header.set_cksum();
        builder
            .append(header, data)
            .map_err(|e| VeyraError::InvalidArchive(e.to_string()))?;
        return Ok(());
    }
    // Path does not fit in the ustar header: use a PAX path extension.
    let placeholder = short_placeholder(path);
    header.set_path(&placeholder).map_err(|e| {
        VeyraError::InvalidArchive(format!("cannot set placeholder path: {e}"))
    })?;
    header.set_cksum();
    builder
        .append_pax_extensions([("path", path.as_bytes())])
        .map_err(|e| VeyraError::InvalidArchive(e.to_string()))?;
    builder
        .append(header, data)
        .map_err(|e| VeyraError::InvalidArchive(e.to_string()))?;
    Ok(())
}

fn short_placeholder(path: &str) -> String {
    let name = path.rsplit('/').next().unwrap_or("entry");
    let safe: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '_' || *c == '-')
        .take(80)
        .collect();
    if safe.is_empty() {
        "entry".to_string()
    } else {
        safe
    }
}

/// Validate that a path is safe to extract: relative, no `..`, no absolute path.
pub fn validate_relative_path(path: &str) -> Result<()> {
    if path.is_empty() {
        return Err(VeyraError::UnsafeEntry("empty path".to_string()));
    }
    if path.starts_with('/') || path.starts_with('\\') {
        return Err(VeyraError::UnsafeEntry(format!(
            "absolute path not allowed: {path}"
        )));
    }
    if path.split('/').any(|c| c == "..") {
        return Err(VeyraError::UnsafeEntry(format!(
            "path traversal not allowed: {path}"
        )));
    }
    if path.contains('\0') {
        return Err(VeyraError::UnsafeEntry(format!(
            "NUL byte in path: {path}"
        )));
    }
    Ok(())
}

/// Validate that a symlink target does not escape the root.
pub fn validate_symlink_target(path: &str, target: &str) -> Result<()> {
    if target.starts_with('/') {
        return Err(VeyraError::UnsafeEntry(format!(
            "symlink {path} has absolute target {target}"
        )));
    }
    // Resolve the target relative to the link's parent directory.
    let mut depth: i32 = path.matches('/').count() as i32;
    for component in target.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                depth -= 1;
                if depth < 0 {
                    return Err(VeyraError::UnsafeEntry(format!(
                        "symlink {path} escapes the root via {target}"
                    )));
                }
            }
            _ => depth += 1,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_regular_and_symlink() {
        let mut archive = Archive::default();
        archive.insert_file("bin/hello", b"#!/bin/sh\necho hi\n".to_vec(), 0o755);
        archive.insert_file("share/data.txt", b"data".to_vec(), 0o644);
        archive.insert_symlink("bin/hello-link", "hello");

        let mut buf = Vec::new();
        archive.write_zstd(&mut buf, 3).unwrap();

        let read = Archive::read_zstd(&buf[..]).unwrap();
        assert_eq!(read.get("bin/hello").unwrap(), b"#!/bin/sh\necho hi\n");
        assert_eq!(read.get("share/data.txt").unwrap(), b"data");
        assert!(matches!(
            read.entries.get("bin/hello-link").unwrap().kind,
            EntryKind::Symlink { .. }
        ));
    }

    #[test]
    fn long_path_uses_pax() {
        let mut archive = Archive::default();
        let long = format!("share/{}/file.txt", "a".repeat(120));
        archive.insert_file(long.clone(), b"x".to_vec(), 0o644);
        let mut buf = Vec::new();
        archive.write_zstd(&mut buf, 3).unwrap();
        let read = Archive::read_zstd(&buf[..]).unwrap();
        assert_eq!(read.get(&long).unwrap(), b"x");
    }

    #[test]
    fn path_validation() {
        assert!(validate_relative_path("bin/hello").is_ok());
        assert!(validate_relative_path("/etc/passwd").is_err());
        assert!(validate_relative_path("../escape").is_err());
        assert!(validate_relative_path("a/../../b").is_err());
    }

    #[test]
    fn symlink_validation() {
        assert!(validate_symlink_target("bin/link", "hello").is_ok());
        assert!(validate_symlink_target("bin/link", "../lib/x").is_ok());
        assert!(validate_symlink_target("bin/link", "../../etc/passwd").is_err());
        assert!(validate_symlink_target("bin/link", "/etc/passwd").is_err());
    }
}
