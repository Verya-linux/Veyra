//! Signature statement, signing, and verification (`package-format.md` Section 8).

use std::collections::BTreeMap;

use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use veyra_core::error::{Result, VeyraError};

pub const STATEMENT_SCHEMA: &str = "org.veyra.signature-statement.v1";
pub const SIGNATURE_SCHEMA: &str = "org.veyra.signature.v1";

/// The identity subset copied from `vapp.json` into the signature statement.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StatementPackage {
    pub id: String,
    pub version: String,
    pub kind: String,
    pub architecture: Vec<String>,
}

/// The JSON object that is canonicalized with JCS and signed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureStatement {
    pub schema: String,
    pub package: StatementPackage,
    pub vapp_sha256: String,
    pub checksums_sha256: String,
    pub files: BTreeMap<String, String>,
}

impl SignatureStatement {
    /// Canonicalize the statement with RFC 8785 JCS.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        serde_jcs::to_vec(self)
            .map_err(|e| VeyraError::SignatureInvalid(format!("JCS canonicalization failed: {e}")))
    }
}

/// The signature file (`signatures/package.sig` or `signatures/<key_id>.sig`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureFile {
    pub schema: String,
    pub algorithm: String,
    pub key_id: String,
    pub signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_at: Option<String>,
}

impl SignatureFile {
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let value = veyra_core::parse_json_no_duplicates(bytes)?;
        let sig: SignatureFile = serde_json::from_value(value)
            .map_err(|e| VeyraError::SignatureInvalid(format!("invalid signature file: {e}")))?;
        if sig.schema != SIGNATURE_SCHEMA {
            return Err(VeyraError::UnsupportedSchema(format!(
                "expected {SIGNATURE_SCHEMA}, got {}",
                sig.schema
            )));
        }
        if sig.algorithm != "ed25519" {
            return Err(VeyraError::SignatureInvalid(format!(
                "unsupported signature algorithm '{}'",
                sig.algorithm
            )));
        }
        Ok(sig)
    }

    pub fn to_json_pretty(&self) -> Result<String> {
        serde_json::to_string_pretty(self).map_err(VeyraError::from)
    }
}

/// Sign a statement with an Ed25519 signing key.
pub fn sign_statement(
    statement: &SignatureStatement,
    signing_key: &SigningKey,
    key_id: &str,
    signed_at: Option<String>,
) -> Result<SignatureFile> {
    let canonical = statement.canonical_bytes()?;
    let signature = signing_key.sign(&canonical);
    Ok(SignatureFile {
        schema: SIGNATURE_SCHEMA.to_string(),
        algorithm: "ed25519".to_string(),
        key_id: key_id.to_string(),
        signature: base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
        signed_at,
    })
}

/// Verify a signature file against a statement and a verifying key.
pub fn verify_signature(
    statement: &SignatureStatement,
    sig: &SignatureFile,
    verifying_key: &VerifyingKey,
) -> Result<()> {
    let canonical = statement.canonical_bytes()?;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(&sig.signature)
        .map_err(|e| VeyraError::SignatureInvalid(format!("invalid base64 signature: {e}")))?;
    let bytes: [u8; 64] = raw.try_into().map_err(|_| {
        VeyraError::SignatureInvalid("signature must be 64 bytes".to_string())
    })?;
    let signature = Signature::from_bytes(&bytes);
    verifying_key
        .verify_strict(&canonical, &signature)
        .map_err(|e| VeyraError::SignatureInvalid(format!("signature verification failed: {e}")))
}

/// Compute the key ID for a verifying key: lowercase hex of its first 8 bytes.
pub fn key_id_for(verifying_key: &VerifyingKey) -> String {
    let bytes = verifying_key.to_bytes();
    hex::encode(&bytes[..8])
}

/// Parse a verifying key from lowercase hex (32 bytes).
pub fn parse_verifying_key(hex_key: &str) -> Result<VerifyingKey> {
    let bytes = hex::decode(hex_key)
        .map_err(|e| VeyraError::SignatureInvalid(format!("invalid key hex: {e}")))?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        VeyraError::SignatureInvalid("verifying key must be 32 bytes".to_string())
    })?;
    VerifyingKey::from_bytes(&arr)
        .map_err(|e| VeyraError::SignatureInvalid(format!("invalid verifying key: {e}")))
}

/// Parse a signing key from lowercase hex (32 bytes).
pub fn parse_signing_key(hex_key: &str) -> Result<SigningKey> {
    let bytes = hex::decode(hex_key)
        .map_err(|e| VeyraError::SignatureInvalid(format!("invalid key hex: {e}")))?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        VeyraError::SignatureInvalid("signing key must be 32 bytes".to_string())
    })?;
    Ok(SigningKey::from_bytes(&arr))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    #[test]
    fn sign_and_verify() {
        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();
        let statement = SignatureStatement {
            schema: STATEMENT_SCHEMA.to_string(),
            package: StatementPackage {
                id: "org.example.Editor".to_string(),
                version: "1.0.0".to_string(),
                kind: "portable".to_string(),
                architecture: vec!["x86_64".to_string()],
            },
            vapp_sha256: "a".repeat(64),
            checksums_sha256: "b".repeat(64),
            files: BTreeMap::from([("vapp.json".to_string(), "a".repeat(64))]),
        };
        let sig = sign_statement(&statement, &signing_key, "test-key", None).unwrap();
        verify_signature(&statement, &sig, &verifying_key).unwrap();
    }

    #[test]
    fn tampered_statement_fails() {
        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();
        let mut statement = SignatureStatement {
            schema: STATEMENT_SCHEMA.to_string(),
            package: StatementPackage {
                id: "org.example.Editor".to_string(),
                version: "1.0.0".to_string(),
                kind: "portable".to_string(),
                architecture: vec!["x86_64".to_string()],
            },
            vapp_sha256: "a".repeat(64),
            checksums_sha256: "b".repeat(64),
            files: BTreeMap::new(),
        };
        let sig = sign_statement(&statement, &signing_key, "test-key", None).unwrap();
        statement.vapp_sha256 = "c".repeat(64);
        assert!(verify_signature(&statement, &sig, &verifying_key).is_err());
    }
}
