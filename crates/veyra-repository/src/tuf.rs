//! Minimal TUF (The Update Framework) metadata implementation.
//!
//! Implements the four top-level roles required by `repository.md` Section 5:
//! root, targets, snapshot, and timestamp. Metadata is signed with Ed25519 over
//! the RFC 8785 JCS encoding of the `signed` object.

use std::collections::BTreeMap;

use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use veyra_core::error::{Result, VeyraError};
use veyra_core::hash::sha256_bytes;

pub const SPEC_VERSION: &str = "1.0.31";

/// A TUF public key.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Key {
    pub keytype: String,
    pub scheme: String,
    pub keyval: KeyVal,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeyVal {
    pub public: String,
}

impl Key {
    /// Build an Ed25519 key from a verifying key.
    pub fn from_verifying_key(vk: &VerifyingKey) -> Self {
        Key {
            keytype: "ed25519".to_string(),
            scheme: "ed25519".to_string(),
            keyval: KeyVal {
                public: hex::encode(vk.to_bytes()),
            },
        }
    }

    /// Compute the TUF key ID: SHA-256 of the JCS encoding of the key object.
    pub fn key_id(&self) -> String {
        let canonical = serde_jcs::to_vec(self).unwrap_or_default();
        sha256_bytes(&canonical)
    }

    /// Parse the verifying key.
    pub fn verifying_key(&self) -> Result<VerifyingKey> {
        if self.keytype != "ed25519" || self.scheme != "ed25519" {
            return Err(VeyraError::SignatureInvalid(format!(
                "unsupported key type {}/{}",
                self.keytype, self.scheme
            )));
        }
        let bytes = hex::decode(&self.keyval.public)
            .map_err(|e| VeyraError::SignatureInvalid(format!("invalid key hex: {e}")))?;
        let arr: [u8; 32] = bytes.try_into().map_err(|_| {
            VeyraError::SignatureInvalid("ed25519 public key must be 32 bytes".to_string())
        })?;
        VerifyingKey::from_bytes(&arr)
            .map_err(|e| VeyraError::SignatureInvalid(format!("invalid verifying key: {e}")))
    }
}

/// A TUF role definition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Role {
    pub keyids: Vec<String>,
    pub threshold: u32,
}

/// A signature over a metadata file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TufSignature {
    pub keyid: String,
    pub sig: String,
}

/// A signed TUF metadata document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Signed<T> {
    pub signatures: Vec<TufSignature>,
    pub signed: T,
}

/// Root metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RootMetadata {
    #[serde(rename = "_type")]
    pub type_: String,
    pub spec_version: String,
    pub version: u64,
    pub expires: String,
    pub consistent_snapshot: bool,
    pub keys: BTreeMap<String, Key>,
    pub roles: BTreeMap<String, Role>,
}

/// A target description.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetDescription {
    pub length: u64,
    pub hashes: BTreeMap<String, String>,
}

/// Targets metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetsMetadata {
    #[serde(rename = "_type")]
    pub type_: String,
    pub spec_version: String,
    pub version: u64,
    pub expires: String,
    pub targets: BTreeMap<String, TargetDescription>,
}

/// A metadata file reference in snapshot/timestamp.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetaFile {
    pub version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hashes: Option<BTreeMap<String, String>>,
}

/// Snapshot metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotMetadata {
    #[serde(rename = "_type")]
    pub type_: String,
    pub spec_version: String,
    pub version: u64,
    pub expires: String,
    pub meta: BTreeMap<String, MetaFile>,
}

/// Timestamp metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimestampMetadata {
    #[serde(rename = "_type")]
    pub type_: String,
    pub spec_version: String,
    pub version: u64,
    pub expires: String,
    pub meta: BTreeMap<String, MetaFile>,
}

/// A set of signing keys used to sign TUF metadata.
#[derive(Default)]
pub struct TufSigner {
    keys: BTreeMap<String, SigningKey>,
}

impl TufSigner {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a signing key and return its TUF key ID.
    pub fn add_key(&mut self, key: SigningKey) -> String {
        let key_id = Key::from_verifying_key(&key.verifying_key()).key_id();
        self.keys.insert(key_id.clone(), key);
        key_id
    }

    /// Return the raw public key bytes for a key ID.
    pub fn public_key(&self, key_id: &str) -> Option<[u8; 32]> {
        self.keys.get(key_id).map(|k| k.verifying_key().to_bytes())
    }

    /// Sign a metadata object, producing a `Signed<T>`.
    pub fn sign<T: Serialize + serde::de::DeserializeOwned>(
        &self,
        signed: &T,
        key_ids: &[String],
    ) -> Result<Signed<T>> {
        let canonical = serde_jcs::to_vec(signed)
            .map_err(|e| VeyraError::Other(format!("JCS canonicalization failed: {e}")))?;
        let mut signatures = Vec::new();
        for key_id in key_ids {
            let key = self.keys.get(key_id).ok_or_else(|| {
                VeyraError::Other(format!("signing key '{key_id}' is not available"))
            })?;
            let sig = key.sign(&canonical);
            signatures.push(TufSignature {
                keyid: key_id.clone(),
                sig: base64::engine::general_purpose::STANDARD.encode(sig.to_bytes()),
            });
        }
        Ok(Signed {
            signatures,
            signed: serde_json::from_value(serde_json::to_value(signed).map_err(|e| {
                VeyraError::Other(format!("serialize metadata: {e}"))
            })?)
            .map_err(|e| VeyraError::Other(format!("deserialize metadata: {e}")))?,
        })
    }
}

/// Verify that a signed metadata document has enough valid signatures for `role`.
pub fn verify_role<T: Serialize>(
    signed: &Signed<T>,
    root: &RootMetadata,
    role_name: &str,
) -> Result<()> {
    let role = root.roles.get(role_name).ok_or_else(|| {
        VeyraError::SignatureInvalid(format!("root metadata has no role '{role_name}'"))
    })?;
    let canonical = serde_jcs::to_vec(&signed.signed)
        .map_err(|e| VeyraError::SignatureInvalid(format!("JCS canonicalization failed: {e}")))?;

    let mut valid_keyids = std::collections::HashSet::new();
    for sig in &signed.signatures {
        if !role.keyids.contains(&sig.keyid) {
            continue;
        }
        let Some(key) = root.keys.get(&sig.keyid) else {
            continue;
        };
        let Ok(vk) = key.verifying_key() else {
            continue;
        };
        let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(&sig.sig) else {
            continue;
        };
        let Ok(bytes) = <[u8; 64]>::try_from(raw.as_slice()) else {
            continue;
        };
        let signature = Signature::from_bytes(&bytes);
        if vk.verify_strict(&canonical, &signature).is_ok() {
            valid_keyids.insert(sig.keyid.clone());
        }
    }

    if (valid_keyids.len() as u32) < role.threshold {
        return Err(VeyraError::SignatureInvalid(format!(
            "role '{role_name}' requires {} valid signature(s), found {}",
            role.threshold,
            valid_keyids.len()
        )));
    }
    Ok(())
}

/// Check that a metadata expiry timestamp is in the future.
pub fn check_not_expired(expires: &str, now: OffsetDateTime) -> Result<()> {
    let expiry = veyra_core::time::parse_rfc3339(expires)?;
    if now > expiry {
        return Err(VeyraError::SignatureInvalid(format!(
            "metadata expired at {expires}"
        )));
    }
    Ok(())
}

/// Check that a new version is not a rollback of a trusted version.
pub fn check_not_rolled_back(new_version: u64, trusted_version: u64) -> Result<()> {
    if new_version < trusted_version {
        return Err(VeyraError::SignatureInvalid(format!(
            "metadata rollback detected: version {new_version} < trusted version {trusted_version}"
        )));
    }
    Ok(())
}

/// Verify a root metadata document against itself (self-signed).
pub fn verify_root(root: &Signed<RootMetadata>) -> Result<()> {
    if root.signed.type_ != "root" {
        return Err(VeyraError::SignatureInvalid(format!(
            "expected root metadata, got '{}'",
            root.signed.type_
        )));
    }
    verify_role(root, &root.signed, "root")
}

/// Verify a timestamp document against root.
pub fn verify_timestamp(
    timestamp: &Signed<TimestampMetadata>,
    root: &RootMetadata,
    now: OffsetDateTime,
    trusted_version: Option<u64>,
) -> Result<()> {
    if timestamp.signed.type_ != "timestamp" {
        return Err(VeyraError::SignatureInvalid(
            "expected timestamp metadata".to_string(),
        ));
    }
    verify_role(timestamp, root, "timestamp")?;
    check_not_expired(&timestamp.signed.expires, now)?;
    if let Some(trusted) = trusted_version {
        check_not_rolled_back(timestamp.signed.version, trusted)?;
    }
    Ok(())
}

/// Verify a snapshot document against root and timestamp.
pub fn verify_snapshot(
    snapshot: &Signed<SnapshotMetadata>,
    root: &RootMetadata,
    timestamp: &Signed<TimestampMetadata>,
    now: OffsetDateTime,
    trusted_version: Option<u64>,
) -> Result<()> {
    if snapshot.signed.type_ != "snapshot" {
        return Err(VeyraError::SignatureInvalid(
            "expected snapshot metadata".to_string(),
        ));
    }
    verify_role(snapshot, root, "snapshot")?;
    check_not_expired(&snapshot.signed.expires, now)?;
    if let Some(trusted) = trusted_version {
        check_not_rolled_back(snapshot.signed.version, trusted)?;
    }
    let expected = timestamp
        .signed
        .meta
        .get("snapshot.json")
        .ok_or_else(|| VeyraError::SignatureInvalid("timestamp has no snapshot.json entry".to_string()))?;
    if expected.version != snapshot.signed.version {
        return Err(VeyraError::SignatureInvalid(format!(
            "snapshot version {} does not match timestamp version {}",
            snapshot.signed.version, expected.version
        )));
    }
    Ok(())
}

/// Verify a targets document against root and snapshot.
pub fn verify_targets(
    targets: &Signed<TargetsMetadata>,
    root: &RootMetadata,
    snapshot: &Signed<SnapshotMetadata>,
    now: OffsetDateTime,
    trusted_version: Option<u64>,
) -> Result<()> {
    if targets.signed.type_ != "targets" {
        return Err(VeyraError::SignatureInvalid(
            "expected targets metadata".to_string(),
        ));
    }
    verify_role(targets, root, "targets")?;
    check_not_expired(&targets.signed.expires, now)?;
    if let Some(trusted) = trusted_version {
        check_not_rolled_back(targets.signed.version, trusted)?;
    }
    let expected = snapshot
        .signed
        .meta
        .get("targets.json")
        .ok_or_else(|| VeyraError::SignatureInvalid("snapshot has no targets.json entry".to_string()))?;
    if expected.version != targets.signed.version {
        return Err(VeyraError::SignatureInvalid(format!(
            "targets version {} does not match snapshot version {}",
            targets.signed.version, expected.version
        )));
    }
    Ok(())
}

/// Verify a target's length and hashes against its description.
pub fn verify_target_bytes(description: &TargetDescription, data: &[u8]) -> Result<()> {
    if data.len() as u64 != description.length {
        return Err(VeyraError::ChecksumMismatch {
            path: "target".to_string(),
            expected: format!("length {}", description.length),
            actual: format!("length {}", data.len()),
        });
    }
    if let Some(expected) = description.hashes.get("sha256") {
        let actual = sha256_bytes(data);
        if &actual != expected {
            return Err(VeyraError::ChecksumMismatch {
                path: "target".to_string(),
                expected: expected.clone(),
                actual,
            });
        }
    }
    Ok(())
}

/// Build a root metadata object.
pub fn build_root(
    version: u64,
    expires: String,
    keys: BTreeMap<String, Key>,
    roles: BTreeMap<String, Role>,
) -> RootMetadata {
    RootMetadata {
        type_: "root".to_string(),
        spec_version: SPEC_VERSION.to_string(),
        version,
        expires,
        consistent_snapshot: true,
        keys,
        roles,
    }
}

/// Build a targets metadata object.
pub fn build_targets(
    version: u64,
    expires: String,
    targets: BTreeMap<String, TargetDescription>,
) -> TargetsMetadata {
    TargetsMetadata {
        type_: "targets".to_string(),
        spec_version: SPEC_VERSION.to_string(),
        version,
        expires,
        targets,
    }
}

/// Build a snapshot metadata object.
pub fn build_snapshot(
    version: u64,
    expires: String,
    meta: BTreeMap<String, MetaFile>,
) -> SnapshotMetadata {
    SnapshotMetadata {
        type_: "snapshot".to_string(),
        spec_version: SPEC_VERSION.to_string(),
        version,
        expires,
        meta,
    }
}

/// Build a timestamp metadata object.
pub fn build_timestamp(
    version: u64,
    expires: String,
    meta: BTreeMap<String, MetaFile>,
) -> TimestampMetadata {
    TimestampMetadata {
        type_: "timestamp".to_string(),
        spec_version: SPEC_VERSION.to_string(),
        version,
        expires,
        meta,
    }
}

/// Compute a `MetaFile` entry for a metadata document.
pub fn meta_file(version: u64, bytes: &[u8]) -> MetaFile {
    let mut hashes = BTreeMap::new();
    hashes.insert("sha256".to_string(), sha256_bytes(bytes));
    MetaFile {
        version,
        length: Some(bytes.len() as u64),
        hashes: Some(hashes),
    }
}

/// Parse a signed metadata document from JSON bytes.
pub fn parse_signed<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<Signed<T>> {
    serde_json::from_slice(bytes)
        .map_err(|e| VeyraError::Validation(format!("invalid TUF metadata: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    fn signer_with(role: &str) -> (TufSigner, String, Key) {
        let mut signer = TufSigner::new();
        let key = SigningKey::generate(&mut OsRng);
        let key_id = signer.add_key(key.clone());
        let public = Key::from_verifying_key(&key.verifying_key());
        let _ = role;
        (signer, key_id, public)
    }

    #[test]
    fn root_self_verifies() {
        let (signer, key_id, public) = signer_with("root");
        let mut keys = BTreeMap::new();
        keys.insert(key_id.clone(), public);
        let mut roles = BTreeMap::new();
        roles.insert(
            "root".to_string(),
            Role {
                keyids: vec![key_id.clone()],
                threshold: 1,
            },
        );
        let root = build_root(1, "2099-01-01T00:00:00Z".to_string(), keys, roles);
        let signed = signer.sign(&root, &[key_id]).unwrap();
        verify_root(&signed).unwrap();
    }

    #[test]
    fn tampered_targets_fail() {
        let (signer, key_id, public) = signer_with("targets");
        let mut keys = BTreeMap::new();
        keys.insert(key_id.clone(), public);
        let mut roles = BTreeMap::new();
        roles.insert(
            "targets".to_string(),
            Role {
                keyids: vec![key_id.clone()],
                threshold: 1,
            },
        );
        let root = build_root(1, "2099-01-01T00:00:00Z".to_string(), keys, roles);
        let mut targets = build_targets(1, "2099-01-01T00:00:00Z".to_string(), BTreeMap::new());
        let mut signed = signer.sign(&targets, &[key_id]).unwrap();
        targets.version = 2;
        signed.signed = targets;
        assert!(verify_role(&signed, &root, "targets").is_err());
    }

    #[test]
    fn rollback_is_rejected() {
        assert!(check_not_rolled_back(1, 2).is_err());
        assert!(check_not_rolled_back(2, 2).is_ok());
        assert!(check_not_rolled_back(3, 2).is_ok());
    }

    #[test]
    fn expiry_is_checked() {
        let now = OffsetDateTime::now_utc();
        assert!(check_not_expired("2099-01-01T00:00:00Z", now).is_ok());
        assert!(check_not_expired("2000-01-01T00:00:00Z", now).is_err());
    }
}
