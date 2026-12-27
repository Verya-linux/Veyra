//! Veyra Runtime descriptors, version ranges, and resolution.
//!
//! Implements `docs/specification/runtime.md`.

pub mod bundle;
pub mod gpu;
pub mod range;
pub mod resolve;
pub mod store;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use veyra_core::error::{Result, VeyraError};

pub use bundle::RuntimeBundle;
pub use gpu::{GpuCache, GpuCompatibility, HostGpuInfo};
pub use range::VersionRange;
pub use resolve::{Resolution, Resolver};
pub use store::{InstalledRuntime, RuntimeStore};

pub const RUNTIME_SCHEMA: &str = "org.veyra.runtime.v1";

/// Runtime ABI identity (`runtime.md` Section 4.1).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Abi {
    pub family: String,
    pub revision: u32,
    pub libc: String,
    pub minimum_glibc: String,
}

/// Module ABI identity (`runtime.md` Section 4.3).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModuleAbi {
    pub family: String,
    pub revision: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compatible_revisions: Option<Vec<u32>>,
}

impl ModuleAbi {
    /// Returns true if this module satisfies a requirement for `revision`.
    pub fn satisfies(&self, revision: u32) -> bool {
        if self.revision == revision {
            return true;
        }
        self.compatible_revisions
            .as_ref()
            .map(|revs| revs.contains(&revision))
            .unwrap_or(false)
    }
}

/// Host GPU driver interface requirement (`runtime.md` Section 4.5).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GpuDriverRequirement {
    pub interface: String,
    pub min_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_version: Option<String>,
}

/// Host requirements (`runtime.md` Section 4.5).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HostRequirements {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_drivers: Option<Vec<GpuDriverRequirement>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_capabilities: Option<Vec<String>>,
}

/// A Runtime dependency (`runtime.md` Section 6.1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeDependency {
    pub runtime: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modules: Option<Vec<String>>,
}

/// A Runtime descriptor (`manifests/runtime.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeDescriptor {
    pub schema: String,
    pub runtime: String,
    pub version: String,
    pub abi: Abi,
    pub modules: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_abi: Option<Map<String, Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_requirements: Option<HostRequirements>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependencies: Option<Vec<RuntimeDependency>>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl RuntimeDescriptor {
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let value = veyra_core::parse_json_no_duplicates(bytes)?;
        let descriptor: RuntimeDescriptor = serde_json::from_value(value)
            .map_err(|e| VeyraError::Validation(format!("invalid runtime descriptor: {e}")))?;
        descriptor.validate()?;
        Ok(descriptor)
    }

    pub fn to_json_pretty(&self) -> Result<String> {
        serde_json::to_string_pretty(self).map_err(VeyraError::from)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != RUNTIME_SCHEMA {
            return Err(VeyraError::UnsupportedSchema(format!(
                "expected {RUNTIME_SCHEMA}, got {}",
                self.schema
            )));
        }
        if !veyra_core::id::is_valid_reverse_dns(&self.runtime) {
            return Err(VeyraError::Validation(format!(
                "runtime '{}' is not a valid reverse-DNS identifier",
                self.runtime
            )));
        }
        parse_runtime_version(&self.version)?;
        if self.modules.is_empty() {
            return Err(VeyraError::Validation(
                "modules must contain at least one module".to_string(),
            ));
        }
        if !self.modules.iter().any(|m| m == "base") {
            return Err(VeyraError::Validation(
                "modules must include 'base'".to_string(),
            ));
        }
        if let Some(module_abi) = &self.module_abi {
            for (name, value) in module_abi {
                let abi: ModuleAbi = serde_json::from_value(value.clone()).map_err(|e| {
                    VeyraError::Validation(format!("module_abi.{name}: {e}"))
                })?;
                if let Some(revs) = &abi.compatible_revisions {
                    if !revs.contains(&abi.revision) {
                        return Err(VeyraError::Validation(format!(
                            "module_abi.{name}.compatible_revisions must contain revision {}",
                            abi.revision
                        )));
                    }
                    let mut seen = std::collections::HashSet::new();
                    for r in revs {
                        if !seen.insert(*r) {
                            return Err(VeyraError::Validation(format!(
                                "module_abi.{name}.compatible_revisions contains duplicates"
                            )));
                        }
                    }
                }
            }
        }
        if let Some(reqs) = &self.host_requirements {
            if let Some(caps) = &reqs.gpu_capabilities {
                for cap in caps {
                    if !GPU_CAPABILITIES.contains(&cap.as_str()) {
                        return Err(VeyraError::Validation(format!(
                            "unknown GPU capability '{cap}'"
                        )));
                    }
                }
            }
            if let Some(drivers) = &reqs.gpu_drivers {
                for d in drivers {
                    if !GPU_INTERFACES.contains(&d.interface.as_str()) {
                        return Err(VeyraError::Validation(format!(
                            "unknown GPU interface '{}'",
                            d.interface
                        )));
                    }
                }
            }
        }
        if let Some(deps) = &self.dependencies {
            for dep in deps {
                if dep.runtime == self.runtime {
                    return Err(VeyraError::Validation(format!(
                        "runtime '{}' depends on itself",
                        self.runtime
                    )));
                }
                VersionRange::parse(&dep.version)?;
            }
        }
        Ok(())
    }

    /// Parse the module ABI map into typed values.
    pub fn parsed_module_abi(&self) -> Result<std::collections::BTreeMap<String, ModuleAbi>> {
        let mut out = std::collections::BTreeMap::new();
        if let Some(map) = &self.module_abi {
            for (name, value) in map {
                let abi: ModuleAbi = serde_json::from_value(value.clone())
                    .map_err(|e| VeyraError::Validation(format!("module_abi.{name}: {e}")))?;
                out.insert(name.clone(), abi);
            }
        }
        Ok(out)
    }
}

pub const GPU_CAPABILITIES: &[&str] = &["compute", "present", "video-decode", "video-encode"];
pub const GPU_INTERFACES: &[&str] = &["vulkan", "opengl", "egl"];

/// Parse a Runtime version (`MAJOR.MINOR` or `MAJOR.MINOR.PATCH`).
pub fn parse_runtime_version(s: &str) -> Result<semver::Version> {
    let normalized = if s.matches('.').count() == 1 {
        format!("{s}.0")
    } else {
        s.to_string()
    };
    semver::Version::parse(&normalized)
        .map_err(|e| VeyraError::Validation(format!("invalid runtime version '{s}': {e}")))
}

/// A module requirement parsed from `name` or `name@revision`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleRequirement {
    pub name: String,
    pub revision: Option<u32>,
}

impl ModuleRequirement {
    pub fn parse(s: &str) -> Result<Self> {
        if let Some((name, rev)) = s.split_once('@') {
            let revision = rev.parse::<u32>().map_err(|_| {
                VeyraError::Validation(format!("invalid module revision in '{s}'"))
            })?;
            Ok(ModuleRequirement {
                name: name.to_string(),
                revision: Some(revision),
            })
        } else {
            Ok(ModuleRequirement {
                name: s.to_string(),
                revision: None,
            })
        }
    }
}
