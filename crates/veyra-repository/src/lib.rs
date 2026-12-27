//! Veyra repository infrastructure: OCI Image Layout, TUF metadata, and the
//! repository client.
//!
//! Implements `docs/specification/repository.md`.

pub mod client;
pub mod config;
pub mod metadata;
pub mod oci;
pub mod publish;
pub mod tuf;

pub use client::{
    add_repository, install_from_repository, refresh_repository, resolve_application,
    search_repositories, select_candidate, Fetcher, HttpFetcher, LocalFetcher,
    RepositoryClient, ResolvedCandidate, VerifiedMetadata,
};
pub use config::{RepositoryConfig, RepositoryConfigFile, RepositoryConfigStore};
pub use metadata::{
    Catalog, CatalogEntry, CatalogEntryDocument, FederationDocument, FederationMember,
    RepositoryMetadata, RepositoryType, RevocationList, RevokedKey, RevokedPackage,
};
pub use oci::{Descriptor, Index, OciLayout, OciLayoutStore};
pub use publish::{PublishPackage, RepositoryBuilder};
pub use tuf::{
    build_root, build_snapshot, build_targets, build_timestamp, check_not_expired,
    check_not_rolled_back, meta_file, parse_signed, verify_role, verify_root, verify_snapshot,
    verify_target_bytes, verify_targets, verify_timestamp, Key, MetaFile, Role, RootMetadata,
    Signed, SnapshotMetadata, TargetDescription, TargetsMetadata, TimestampMetadata, TufSigner,
};
