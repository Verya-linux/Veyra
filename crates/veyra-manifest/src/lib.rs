//! Veyra application manifest (`manifests/application.json`).
//!
//! Implements the schema and validation rules from `docs/specification/manifest.md`
//! and the permission declaration format from `docs/specification/permissions.md`.

pub mod permissions;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use veyra_core::error::{Result, VeyraError};
use veyra_core::id::{is_valid_architecture, is_valid_reverse_dns};

pub use permissions::{PermissionState, Permissions};

/// The v0.1 application manifest schema identifier.
pub const SCHEMA: &str = "org.veyra.application.v1";

/// A parsed and validated application manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplicationManifest {
    pub schema: String,
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub architecture: Vec<String>,
    pub runtime: RuntimeRequirement,
    pub execution: Execution,
    pub entrypoint: Entrypoint,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entrypoints: Option<Vec<Entrypoint>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<Permissions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Metadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desktop: Option<Desktop>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update: Option<Update>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<Resources>,
    /// Unknown fields are preserved when rewriting a manifest.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeRequirement {
    pub id: String,
    pub version: String,
    pub mode: RuntimeMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modules: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuntimeMode {
    Shared,
    Bundled,
    Hybrid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Execution {
    pub default: ExecutionMode,
    pub supported: Vec<ExecutionMode>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExecutionMode {
    Sandbox,
    Portable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entrypoint {
    pub command: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<Permissions>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Metadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintainer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub categories: Option<Vec<String>>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Desktop {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_types: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Update {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
}

/// Resource limits enforced with cgroups v2 (`execution.md` Section 7).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Resources {
    /// Maximum memory in bytes (`memory.max`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_max_bytes: Option<u64>,
    /// Maximum number of processes (`pids.max`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pids_max: Option<u32>,
    /// CPU quota as a percentage of one CPU (100 = one full core).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_max_percent: Option<u32>,
}

impl ApplicationManifest {
    /// Parse and validate a manifest from JSON bytes.
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let value = veyra_core::parse_json_no_duplicates(bytes)?;
        let manifest: ApplicationManifest = serde_json::from_value(value)
            .map_err(|e| VeyraError::Validation(format!("invalid manifest: {e}")))?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Serialize the manifest back to JSON, preserving unknown fields.
    pub fn to_json_pretty(&self) -> Result<String> {
        serde_json::to_string_pretty(self).map_err(VeyraError::from)
    }

    /// Validate all MUST constraints from `manifest.md`.
    pub fn validate(&self) -> Result<()> {
        if self.schema != SCHEMA {
            return Err(VeyraError::UnsupportedSchema(format!(
                "expected {SCHEMA}, got {}",
                self.schema
            )));
        }
        if !is_valid_reverse_dns(&self.id) {
            return Err(VeyraError::Validation(format!(
                "id '{}' is not a valid reverse-DNS identifier",
                self.id
            )));
        }
        if self.name.is_empty() || self.name.chars().count() > 128 {
            return Err(VeyraError::Validation(
                "name must be non-empty and at most 128 characters".to_string(),
            ));
        }
        semver::Version::parse(&self.version).map_err(|e| {
            VeyraError::Validation(format!("version '{}' is not SemVer: {e}", self.version))
        })?;
        if let Some(desc) = &self.description {
            if desc.chars().count() > 256 {
                return Err(VeyraError::Validation(
                    "description must be at most 256 characters".to_string(),
                ));
            }
        }
        self.validate_architecture()?;
        self.validate_runtime()?;
        self.validate_execution()?;
        self.validate_entrypoint()?;
        self.validate_entrypoints()?;
        if let Some(perms) = &self.permissions {
            perms.validate()?;
        }
        Ok(())
    }

    fn validate_architecture(&self) -> Result<()> {
        if self.architecture.is_empty() {
            return Err(VeyraError::Validation(
                "architecture must contain at least one identifier".to_string(),
            ));
        }
        let mut seen = std::collections::HashSet::new();
        for arch in &self.architecture {
            if !is_valid_architecture(arch) {
                return Err(VeyraError::Validation(format!(
                    "unknown architecture identifier '{arch}'"
                )));
            }
            if !seen.insert(arch) {
                return Err(VeyraError::Validation(format!(
                    "duplicate architecture identifier '{arch}'"
                )));
            }
        }
        Ok(())
    }

    fn validate_runtime(&self) -> Result<()> {
        if !is_valid_reverse_dns(&self.runtime.id) {
            return Err(VeyraError::Validation(format!(
                "runtime.id '{}' is not a valid reverse-DNS identifier",
                self.runtime.id
            )));
        }
        if self.runtime.version.is_empty() {
            return Err(VeyraError::Validation(
                "runtime.version must not be empty".to_string(),
            ));
        }
        Ok(())
    }

    fn validate_execution(&self) -> Result<()> {
        if self.execution.supported.is_empty() {
            return Err(VeyraError::Validation(
                "execution.supported must contain at least one mode".to_string(),
            ));
        }
        let mut seen = std::collections::HashSet::new();
        for mode in &self.execution.supported {
            if !seen.insert(*mode) {
                return Err(VeyraError::Validation(
                    "execution.supported contains duplicates".to_string(),
                ));
            }
        }
        if !self.execution.supported.contains(&self.execution.default) {
            return Err(VeyraError::Validation(
                "execution.default must be an element of execution.supported".to_string(),
            ));
        }
        if self.execution.default == ExecutionMode::Portable {
            let reason = self
                .metadata
                .as_ref()
                .and_then(|m| m.execution_reason.as_ref());
            if reason.map(|r| r.trim().is_empty()).unwrap_or(true) {
                return Err(VeyraError::Validation(
                    "default portable execution requires metadata.execution_reason".to_string(),
                ));
            }
        }
        Ok(())
    }

    fn validate_entrypoint(&self) -> Result<()> {
        validate_entrypoint_common(&self.entrypoint, "entrypoint")?;
        Ok(())
    }

    fn validate_entrypoints(&self) -> Result<()> {
        let Some(entrypoints) = &self.entrypoints else {
            return Ok(());
        };
        let mut seen = std::collections::HashSet::new();
        for (i, ep) in entrypoints.iter().enumerate() {
            let path = format!("entrypoints[{i}]");
            validate_entrypoint_common(ep, &path)?;
            let name = ep.name.as_deref().ok_or_else(|| {
                VeyraError::Validation(format!("{path}.name is required"))
            })?;
            if name == "default" {
                return Err(VeyraError::Validation(
                    "entrypoints must not contain an entrypoint named 'default'".to_string(),
                ));
            }
            if !seen.insert(name.to_string()) {
                return Err(VeyraError::Validation(format!(
                    "duplicate entrypoint name '{name}'"
                )));
            }
            if let Some(perms) = &ep.permissions {
                perms.validate()?;
                if let Some(top) = &self.permissions {
                    perms.validate_narrows(top).map_err(|e| {
                        VeyraError::Validation(format!("{path}.permissions: {e}"))
                    })?;
                } else {
                    return Err(VeyraError::Validation(format!(
                        "{path}.permissions declared but top-level permissions is absent"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Return the entrypoint selected by `name`, or the default entrypoint.
    pub fn select_entrypoint(&self, name: Option<&str>) -> Result<&Entrypoint> {
        match name {
            None | Some("default") => Ok(&self.entrypoint),
            Some(name) => self
                .entrypoints
                .as_ref()
                .and_then(|eps| eps.iter().find(|ep| ep.name.as_deref() == Some(name)))
                .ok_or_else(|| {
                    let mut valid: Vec<&str> = vec!["default"];
                    if let Some(eps) = &self.entrypoints {
                        valid.extend(eps.iter().filter_map(|ep| ep.name.as_deref()));
                    }
                    VeyraError::Validation(format!(
                        "unknown entrypoint '{name}'; valid entrypoints: {}",
                        valid.join(", ")
                    ))
                }),
        }
    }
}

fn validate_entrypoint_common(ep: &Entrypoint, path: &str) -> Result<()> {
    if ep.command.is_empty() {
        return Err(VeyraError::Validation(format!(
            "{path}.command must not be empty"
        )));
    }
    if ep.command.starts_with('/') {
        return Err(VeyraError::Validation(format!(
            "{path}.command must be a relative path"
        )));
    }
    if ep.command.split('/').any(|c| c == "..") {
        return Err(VeyraError::Validation(format!(
            "{path}.command must not contain '..'"
        )));
    }
    if let Some(args) = &ep.arguments {
        for arg in args {
            if arg.contains('\0') {
                return Err(VeyraError::Validation(format!(
                    "{path}.arguments must not contain NUL bytes"
                )));
            }
            validate_argument_variables(arg).map_err(|e| {
                VeyraError::Validation(format!("{path}.arguments: {e}"))
            })?;
        }
    }
    Ok(())
}

/// Validate `${VAR}` references in an argument.
///
/// Only the four variables defined in manifest.md Section 8.1 are allowed.
pub fn validate_argument_variables(arg: &str) -> std::result::Result<(), String> {
    const ALLOWED: &[&str] = &["APP_ROOT", "APP_DATA", "APP_ID", "APP_VERSION"];
    let bytes = arg.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            let start = i + 2;
            let Some(end_rel) = arg[start..].find('}') else {
                return Err(format!("unterminated variable reference in '{arg}'"));
            };
            let name = &arg[start..start + end_rel];
            if !ALLOWED.contains(&name) {
                return Err(format!("unknown variable '${{{name}}}' in '{arg}'"));
            }
            i = start + end_rel + 1;
        } else {
            i += 1;
        }
    }
    Ok(())
}

/// Expand the allowed `${VAR}` references in an argument.
pub fn expand_argument(
    arg: &str,
    app_root: &str,
    app_data: &str,
    app_id: &str,
    app_version: &str,
) -> String {
    let mut out = String::with_capacity(arg.len());
    let bytes = arg.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            if let Some(end_rel) = arg[i + 2..].find('}') {
                let name = &arg[i + 2..i + 2 + end_rel];
                let replacement = match name {
                    "APP_ROOT" => Some(app_root),
                    "APP_DATA" => Some(app_data),
                    "APP_ID" => Some(app_id),
                    "APP_VERSION" => Some(app_version),
                    _ => None,
                };
                if let Some(value) = replacement {
                    out.push_str(value);
                    i = i + 2 + end_rel + 1;
                    continue;
                }
            }
        }
        // Copy one UTF-8 character.
        let ch = arg[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

