//! Core types and utilities shared by all Veyra crates.

pub mod error;
pub mod hash;
pub mod id;
pub mod json;
pub mod scope;
pub mod time;

pub use error::{Result, VeyraError};
pub use hash::{sha256_bytes, sha256_file, sha256_hex};
pub use id::{is_valid_architecture, is_valid_reverse_dns};
pub use json::parse_json_no_duplicates;
pub use scope::Scope;
