//! Veyra security manager: permission profiles, human-readable permission
//! presentation, and trust evaluation.
//!
//! Implements `docs/specification/permissions.md` and the trust rules from
//! `docs/specification/package-format.md` Section 8 and
//! `docs/specification/repository.md` Section 5.

pub mod presentation;
pub mod profile;
pub mod trust;

pub use presentation::{describe_permission, describe_permissions, PermissionLine};
pub use profile::{builtin_profiles, resolve_profile, PermissionProfile, ProfileError};
pub use trust::{evaluate_package_trust, TrustDecision, TrustReport};
