//! Trust evaluation for packages and repositories.
//!
//! Implements the trust rules from `package-format.md` Section 8 and
//! `repository.md` Section 5.

use serde::{Deserialize, Serialize};

use veyra_core::error::Result;
use veyra_package::{Package, SignatureStatus};

/// The trust decision for a package.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TrustDecision {
    /// Verified against a trusted key.
    Trusted,
    /// Signature is valid but the key is not trusted.
    Untrusted,
    /// No signature is present.
    Unsigned,
    /// Signature verification failed or the package is revoked.
    Rejected,
}

/// A detailed trust report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustReport {
    pub decision: TrustDecision,
    pub signature_status: String,
    pub key_id: Option<String>,
    pub reasons: Vec<String>,
}

/// Evaluate the trust of a package given a list of trusted verifying keys.
pub fn evaluate_package_trust(
    package: &Package,
    trusted_keys: &[ed25519_dalek::VerifyingKey],
) -> Result<TrustReport> {
    let status = package.verify_signatures(trusted_keys)?;
    let mut reasons = Vec::new();
    let (decision, signature_status, key_id) = match status {
        SignatureStatus::Verified { key_id } => {
            reasons.push(format!("signature verified with trusted key {key_id}"));
            (TrustDecision::Trusted, "verified".to_string(), Some(key_id))
        }
        SignatureStatus::Untrusted => {
            reasons.push("signature is valid but no trusted key matched".to_string());
            (TrustDecision::Untrusted, "untrusted".to_string(), None)
        }
        SignatureStatus::Unsigned => {
            reasons.push("package is unsigned".to_string());
            (TrustDecision::Unsigned, "unsigned".to_string(), None)
        }
    };
    Ok(TrustReport {
        decision,
        signature_status,
        key_id,
        reasons,
    })
}
