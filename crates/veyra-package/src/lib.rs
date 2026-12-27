//! Veyra package format (VAPP) implementation.
//!
//! Implements `docs/specification/package-format.md`.

pub mod archive;
pub mod descriptor;
pub mod package;
pub mod signature;

pub use archive::{Archive, ArchiveEntry, EntryKind};
pub use descriptor::{
    BuildMetadata, ChecksumManifest, LayerEntry, PackageDescriptor, PackageKind, Validity,
    CHECKSUMS_SCHEMA, LAYER_MEDIA_TYPE, PACKAGE_SCHEMA,
};
pub use package::{
    make_layer_entry, ExtractedContent, Package, SignatureStatus, VerificationReport,
};
pub use signature::{
    key_id_for, parse_signing_key, parse_verifying_key, sign_statement, verify_signature,
    SignatureFile, SignatureStatement, StatementPackage, SIGNATURE_SCHEMA, STATEMENT_SCHEMA,
};
