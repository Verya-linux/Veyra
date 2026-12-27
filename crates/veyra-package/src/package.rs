//! High-level VAPP package reading, verification, writing, and conversion.

use std::collections::BTreeMap;
use std::path::Path;

use ed25519_dalek::VerifyingKey;

use veyra_core::error::{Result, VeyraError};
use veyra_core::hash::sha256_bytes;
use veyra_manifest::ApplicationManifest;

use crate::archive::{validate_relative_path, validate_symlink_target, Archive, EntryKind};
use crate::descriptor::{
    ChecksumManifest, LayerEntry, PackageDescriptor, PackageKind, LAYER_MEDIA_TYPE,
};
use crate::signature::{
    sign_statement, verify_signature, SignatureFile, SignatureStatement, StatementPackage,
    STATEMENT_SCHEMA,
};

/// A fully loaded VAPP package.
#[derive(Debug, Clone)]
pub struct Package {
    /// Raw bytes of `vapp.json` (exactly as stored in the archive).
    pub descriptor_bytes: Vec<u8>,
    pub descriptor: PackageDescriptor,
    /// Raw bytes of `checksums/sha256.json`.
    pub checksums_bytes: Vec<u8>,
    pub checksums: ChecksumManifest,
    pub manifest: ApplicationManifest,
    /// All non-signature, non-checksum files in the archive, keyed by path.
    pub files: BTreeMap<String, Vec<u8>>,
    /// Signature files found under `signatures/`.
    pub signatures: Vec<(String, SignatureFile)>,
}

/// Result of verifying a package.
#[derive(Debug, Clone)]
pub struct VerificationReport {
    pub checksums_ok: bool,
    pub signature_status: SignatureStatus,
    pub layers_ok: bool,
    pub identity_ok: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureStatus {
    /// No signature files were present.
    Unsigned,
    /// At least one signature verified against a trusted key.
    Verified { key_id: String },
    /// Signatures were present but none verified against a trusted key.
    Untrusted,
}

impl Package {
    /// Load a package from a `.vapp` or `.vapply` file, verifying structure and
    /// checksums but not signatures.
    pub fn open(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path).map_err(|source| VeyraError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or_default();
        Self::from_bytes(&bytes, Some(ext))
    }

    /// Load a package from bytes. `extension` is used to check kind consistency.
    pub fn from_bytes(bytes: &[u8], extension: Option<&str>) -> Result<Self> {
        let archive = Archive::read_zstd(bytes)?;
        Self::from_archive(archive, extension)
    }

    /// Load a package from an already-parsed archive.
    pub fn from_archive(archive: Archive, extension: Option<&str>) -> Result<Self> {
        // 1. vapp.json must be present and parseable.
        let descriptor_bytes = archive
            .get("vapp.json")
            .ok_or_else(|| VeyraError::MissingEntry("vapp.json".to_string()))?
            .to_vec();
        let descriptor = PackageDescriptor::from_json(&descriptor_bytes)?;

        // 2. Kind must match the file extension.
        if let Some(ext) = extension {
            match PackageKind::from_extension(ext) {
                Some(kind) if kind == descriptor.kind => {}
                Some(kind) => {
                    return Err(VeyraError::KindMismatch(format!(
                        "extension .{ext} implies {}, but vapp.json declares {}",
                        kind.extension(),
                        descriptor.kind.extension()
                    )));
                }
                None => {
                    return Err(VeyraError::KindMismatch(format!(
                        "unsupported package extension .{ext}"
                    )));
                }
            }
        }

        // 3. Checksums manifest must be present and parseable.
        let checksums_bytes = archive
            .get("checksums/sha256.json")
            .ok_or_else(|| VeyraError::MissingEntry("checksums/sha256.json".to_string()))?
            .to_vec();
        let checksums = ChecksumManifest::from_json(&checksums_bytes)?;

        // 4. Verify every listed file and reject unlisted files.
        let mut files = BTreeMap::new();
        let mut signatures = Vec::new();
        for (path, entry) in &archive.entries {
            if path == "checksums/sha256.json" {
                continue;
            }
            if path.starts_with("signatures/") {
                if matches!(entry.kind, EntryKind::Regular) {
                    let sig = SignatureFile::from_json(&entry.data)?;
                    signatures.push((path.clone(), sig));
                }
                continue;
            }
            if matches!(entry.kind, EntryKind::Regular) {
                files.insert(path.clone(), entry.data.clone());
            }
        }

        for (path, expected) in &checksums.files {
            let actual = files.get(path).ok_or_else(|| {
                VeyraError::MissingEntry(format!("{path} (listed in checksums)"))
            })?;
            let digest = sha256_bytes(actual);
            if &digest != expected {
                return Err(VeyraError::ChecksumMismatch {
                    path: path.clone(),
                    expected: expected.clone(),
                    actual: digest,
                });
            }
        }
        for path in files.keys() {
            if !checksums.files.contains_key(path) {
                return Err(VeyraError::UnexpectedFile(path.clone()));
            }
        }
        // `vapp.json` is verified above but is not part of the payload file map.
        files.remove("vapp.json");

        // 5. Parse the application manifest and check identity consistency.
        let manifest_bytes = files
            .get("manifests/application.json")
            .ok_or_else(|| VeyraError::MissingEntry("manifests/application.json".to_string()))?;
        let manifest = ApplicationManifest::from_json(manifest_bytes)?;
        if manifest.id != descriptor.id {
            return Err(VeyraError::Validation(format!(
                "id mismatch: vapp.json has '{}', manifest has '{}'",
                descriptor.id, manifest.id
            )));
        }
        if manifest.version != descriptor.version {
            return Err(VeyraError::Validation(format!(
                "version mismatch: vapp.json has '{}', manifest has '{}'",
                descriptor.version, manifest.version
            )));
        }
        if manifest.architecture != descriptor.architecture {
            return Err(VeyraError::Validation(
                "architecture mismatch between vapp.json and manifest".to_string(),
            ));
        }

        // 6. Validate layer metadata against the archive.
        for layer in &descriptor.layers {
            let data = files.get(&layer.path).ok_or_else(|| {
                VeyraError::MissingEntry(format!("layer '{}' at {}", layer.name, layer.path))
            })?;
            let digest = sha256_bytes(data);
            if digest != layer.sha256 {
                return Err(VeyraError::ChecksumMismatch {
                    path: layer.path.clone(),
                    expected: layer.sha256.clone(),
                    actual: digest,
                });
            }
            if data.len() as u64 != layer.size {
                return Err(VeyraError::Validation(format!(
                    "layer '{}' size mismatch: expected {}, got {}",
                    layer.name,
                    layer.size,
                    data.len()
                )));
            }
        }

        Ok(Package {
            descriptor_bytes,
            descriptor,
            checksums_bytes,
            checksums,
            manifest,
            files,
            signatures,
        })
    }

    /// Build the signature statement from the package contents.
    pub fn signature_statement(&self) -> SignatureStatement {
        SignatureStatement {
            schema: STATEMENT_SCHEMA.to_string(),
            package: StatementPackage {
                id: self.descriptor.id.clone(),
                version: self.descriptor.version.clone(),
                kind: match self.descriptor.kind {
                    PackageKind::Portable => "portable".to_string(),
                    PackageKind::Installable => "installable".to_string(),
                },
                architecture: self.descriptor.architecture.clone(),
            },
            vapp_sha256: sha256_bytes(&self.descriptor_bytes),
            checksums_sha256: sha256_bytes(&self.checksums_bytes),
            files: self.checksums.files.clone(),
        }
    }

    /// Verify signatures against a set of trusted keys.
    pub fn verify_signatures(&self, trusted_keys: &[VerifyingKey]) -> Result<SignatureStatus> {
        if self.signatures.is_empty() {
            return Ok(SignatureStatus::Unsigned);
        }
        let statement = self.signature_statement();
        for (_, sig) in &self.signatures {
            for key in trusted_keys {
                if verify_signature(&statement, sig, key).is_ok() {
                    return Ok(SignatureStatus::Verified {
                        key_id: sig.key_id.clone(),
                    });
                }
            }
        }
        Ok(SignatureStatus::Untrusted)
    }

    /// Verify the package including signatures against trusted keys.
    pub fn verify(&self, trusted_keys: &[VerifyingKey]) -> Result<VerificationReport> {
        let signature_status = self.verify_signatures(trusted_keys)?;
        Ok(VerificationReport {
            checksums_ok: true,
            signature_status,
            layers_ok: true,
            identity_ok: true,
        })
    }

    /// Extract and validate all layers in order.
    ///
    /// Returns the merged file map (path -> bytes), symlink map (path -> target),
    /// and file modes (path -> mode).
    pub fn extract_layers(&self) -> Result<ExtractedContent> {
        let mut content = ExtractedContent::default();
        for layer in &self.descriptor.layers {
            let data = self.files.get(&layer.path).ok_or_else(|| {
                VeyraError::MissingEntry(format!("layer '{}' at {}", layer.name, layer.path))
            })?;
            let archive = Archive::read_zstd(&data[..])?;
            for (path, entry) in archive.entries {
                validate_relative_path(&path)?;
                match &entry.kind {
                    EntryKind::Regular => {
                        if entry.mode & 0o6000 != 0 {
                            return Err(VeyraError::UnsafeEntry(format!(
                                "setuid/setgid bit present on {path}"
                            )));
                        }
                        content.files.insert(path.clone(), entry.data);
                        content.modes.insert(path, entry.mode);
                    }
                    EntryKind::Symlink { target } => {
                        validate_symlink_target(&path, target)?;
                        content.symlinks.insert(path, target.clone());
                    }
                    EntryKind::Directory => {}
                    EntryKind::Other(kind) => {
                        return Err(VeyraError::UnsafeEntry(format!(
                            "forbidden entry type {kind} at {path}"
                        )));
                    }
                }
            }
        }
        Ok(content)
    }

    /// Serialize the package back to a `.vapp` / `.vapply` byte stream.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut archive = Archive::default();
        archive.insert_file("vapp.json", self.descriptor_bytes.clone(), 0o644);
        for (path, data) in &self.files {
            if path == "vapp.json" {
                continue;
            }
            archive.insert_file(path.clone(), data.clone(), 0o644);
        }
        archive.insert_file(
            "checksums/sha256.json",
            self.checksums_bytes.clone(),
            0o644,
        );
        for (path, sig) in &self.signatures {
            let json = sig.to_json_pretty()?;
            archive.insert_file(path.clone(), json.into_bytes(), 0o644);
        }
        let mut out = Vec::new();
        archive.write_zstd(&mut out, 3)?;
        Ok(out)
    }

    /// Convert between `.vapp` and `.vapply` by changing only `kind`.
    ///
    /// The payload is preserved; the signature is dropped because it no longer
    /// matches the modified `vapp.json`.
    pub fn convert(&self, target: PackageKind) -> Result<Package> {
        if self.descriptor.kind == target {
            return Ok(self.clone());
        }
        let mut descriptor = self.descriptor.clone();
        descriptor.kind = target;
        let descriptor_bytes = descriptor.to_json_pretty()?.into_bytes();

        // Recompute checksums for vapp.json; all other files are unchanged.
        let mut checksums = self.checksums.clone();
        checksums
            .files
            .insert("vapp.json".to_string(), sha256_bytes(&descriptor_bytes));
        let checksums_bytes = checksums.to_json_pretty()?.into_bytes();

        Ok(Package {
            descriptor_bytes,
            descriptor,
            checksums_bytes,
            checksums,
            manifest: self.manifest.clone(),
            files: self.files.clone(),
            signatures: Vec::new(),
        })
    }

    /// Sign the package and return a new package with the signature attached.
    pub fn sign(
        &self,
        signing_key: &ed25519_dalek::SigningKey,
        key_id: &str,
        signed_at: Option<String>,
    ) -> Result<Package> {
        let statement = self.signature_statement();
        let sig = sign_statement(&statement, signing_key, key_id, signed_at)?;
        let mut out = self.clone();
        out.signatures = vec![(format!("signatures/{key_id}.sig"), sig)];
        Ok(out)
    }

    /// Build a package from parts. Used by the builder and tests.
    pub fn build(
        descriptor: PackageDescriptor,
        manifest: ApplicationManifest,
        files: BTreeMap<String, Vec<u8>>,
    ) -> Result<Package> {
        let descriptor_bytes = descriptor.to_json_pretty()?.into_bytes();
        let manifest_bytes = manifest.to_json_pretty()?.into_bytes();
        let mut files = files;
        files.insert("manifests/application.json".to_string(), manifest_bytes);

        let mut checksums_files = BTreeMap::new();
        checksums_files.insert("vapp.json".to_string(), sha256_bytes(&descriptor_bytes));
        for (path, data) in &files {
            checksums_files.insert(path.clone(), sha256_bytes(data));
        }
        let checksums = ChecksumManifest {
            schema: crate::descriptor::CHECKSUMS_SCHEMA.to_string(),
            algorithm: "sha256".to_string(),
            files: checksums_files,
        };
        let checksums_bytes = checksums.to_json_pretty()?.into_bytes();
        Ok(Package {
            descriptor_bytes,
            descriptor,
            checksums_bytes,
            checksums,
            manifest,
            files,
            signatures: Vec::new(),
        })
    }
}

/// Content extracted from all layers of a package.
#[derive(Debug, Clone, Default)]
pub struct ExtractedContent {
    pub files: BTreeMap<String, Vec<u8>>,
    pub symlinks: BTreeMap<String, String>,
    pub modes: BTreeMap<String, u32>,
}

/// Build a layer entry from raw TAR+Zstd bytes.
pub fn make_layer_entry(name: &str, path: &str, data: &[u8]) -> LayerEntry {
    LayerEntry {
        name: name.to_string(),
        path: path.to_string(),
        media_type: LAYER_MEDIA_TYPE.to_string(),
        sha256: sha256_bytes(data),
        size: data.len() as u64,
    }
}
