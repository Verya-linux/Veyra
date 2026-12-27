//! Host GPU driver compatibility checks (`runtime.md` Section 4.5,
//! `execution.md` Section 4.2).

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use veyra_core::error::{Result, VeyraError};
use veyra_core::hash::sha256_bytes;

use crate::{GpuDriverRequirement, HostRequirements, RuntimeDescriptor};

/// Host GPU interface versions reported by the host.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HostGpuInfo {
    /// interface -> version string (for example `vulkan` -> `1.3.275`)
    pub interfaces: BTreeMap<String, String>,
    /// Host capabilities derived from the interfaces.
    pub capabilities: Vec<String>,
    /// Driver version string, used as part of the cache key.
    pub driver_version: String,
    /// Kernel release string, used as part of the cache key.
    pub kernel_release: String,
}

/// Result of a GPU compatibility check.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuCompatibility {
    pub compatible: bool,
    pub checked_interfaces: Vec<InterfaceCheck>,
    pub missing_capabilities: Vec<String>,
    pub diagnostics: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterfaceCheck {
    pub interface: String,
    pub host_version: Option<String>,
    pub supported_ranges: Vec<String>,
    pub ok: bool,
}

/// Check host GPU compatibility against a Runtime's host requirements.
pub fn check(requirements: &HostRequirements, host: &HostGpuInfo) -> GpuCompatibility {
    let mut diagnostics = Vec::new();
    let mut checked_interfaces = Vec::new();
    let mut compatible = true;

    // Capability check (primary).
    let required_caps: Vec<String> = requirements
        .gpu_capabilities
        .clone()
        .unwrap_or_else(|| vec!["present".to_string()]);
    let mut missing_capabilities = Vec::new();
    for cap in &required_caps {
        if !host.capabilities.contains(cap) {
            missing_capabilities.push(cap.clone());
            compatible = false;
        }
    }
    if !missing_capabilities.is_empty() {
        diagnostics.push(format!(
            "host GPU is missing required capabilities: {}",
            missing_capabilities.join(", ")
        ));
    }

    // Interface version check (secondary).
    if let Some(drivers) = &requirements.gpu_drivers {
        let mut by_interface: BTreeMap<&str, Vec<&GpuDriverRequirement>> = BTreeMap::new();
        for d in drivers {
            by_interface.entry(d.interface.as_str()).or_default().push(d);
        }
        for (interface, reqs) in by_interface {
            let host_version = host.interfaces.get(interface).cloned();
            let supported_ranges: Vec<String> = reqs
                .iter()
                .map(|r| match &r.max_version {
                    Some(max) => format!("{}..={}", r.min_version, max),
                    None => format!(">={}", r.min_version),
                })
                .collect();
            let ok = match &host_version {
                Some(version) => reqs.iter().any(|r| version_in_range(version, r)),
                None => false,
            };
            if !ok {
                compatible = false;
                match &host_version {
                    Some(version) => diagnostics.push(format!(
                        "host GPU interface '{interface}' version {version} is outside the supported range ({})",
                        supported_ranges.join(", ")
                    )),
                    None => diagnostics.push(format!(
                        "host does not report GPU interface '{interface}' (supported: {})",
                        supported_ranges.join(", ")
                    )),
                }
            }
            checked_interfaces.push(InterfaceCheck {
                interface: interface.to_string(),
                host_version,
                supported_ranges,
                ok,
            });
        }
    }

    GpuCompatibility {
        compatible,
        checked_interfaces,
        missing_capabilities,
        diagnostics,
    }
}

/// Returns true if `version` is within the requirement's range.
pub fn version_in_range(version: &str, req: &GpuDriverRequirement) -> bool {
    let Some(v) = parse_version(version) else {
        return false;
    };
    let Some(min) = parse_version(&req.min_version) else {
        return false;
    };
    if v < min {
        return false;
    }
    if let Some(max) = &req.max_version {
        let Some(max) = parse_version(max) else {
            return false;
        };
        if v > max {
            return false;
        }
    }
    true
}

fn parse_version(s: &str) -> Option<Vec<u64>> {
    let mut parts = Vec::new();
    for p in s.split('.') {
        parts.push(p.parse::<u64>().ok()?);
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts)
    }
}

/// Cache key for a GPU compatibility result (`execution.md` Section 4.2).
pub fn cache_key(host: &HostGpuInfo, descriptor: &RuntimeDescriptor) -> String {
    let req_json = serde_json::to_string(&descriptor.host_requirements).unwrap_or_default();
    let req_digest = sha256_bytes(req_json.as_bytes());
    sha256_bytes(
        format!(
            "{}|{}|{}|{}",
            host.driver_version, host.kernel_release, req_digest, descriptor.runtime
        )
        .as_bytes(),
    )
}

/// A simple on-disk cache for GPU compatibility results.
#[derive(Debug, Clone)]
pub struct GpuCache {
    dir: PathBuf,
}

impl GpuCache {
    pub fn new(state_dir: PathBuf) -> Self {
        GpuCache {
            dir: state_dir.join("gpu-cache"),
        }
    }

    pub fn get(&self, key: &str) -> Option<GpuCompatibility> {
        let path = self.dir.join(format!("{key}.json"));
        let bytes = std::fs::read(path).ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    pub fn put(&self, key: &str, value: &GpuCompatibility) -> Result<()> {
        std::fs::create_dir_all(&self.dir).map_err(|source| VeyraError::Io {
            path: self.dir.clone(),
            source,
        })?;
        let path = self.dir.join(format!("{key}.json"));
        let bytes = serde_json::to_vec_pretty(value)
            .map_err(|e| VeyraError::Other(format!("serialize gpu cache: {e}")))?;
        std::fs::write(&path, bytes).map_err(|source| VeyraError::Io {
            path,
            source,
        })?;
        Ok(())
    }
}

/// Inspect the host for GPU interfaces. On Linux this reads the loader
/// libraries and `/proc`; on other platforms it reports no GPU interfaces.
pub fn inspect_host() -> HostGpuInfo {
    let kernel_release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string());

    #[cfg(target_os = "linux")]
    {
        let mut interfaces = BTreeMap::new();
        let mut capabilities = Vec::new();
        if let Some(v) = detect_vulkan() {
            interfaces.insert("vulkan".to_string(), v);
            capabilities.push("compute".to_string());
            capabilities.push("present".to_string());
        }
        if let Some(v) = detect_opengl() {
            interfaces.insert("opengl".to_string(), v);
            if !capabilities.contains(&"present".to_string()) {
                capabilities.push("present".to_string());
            }
        }
        if let Some(v) = detect_egl() {
            interfaces.insert("egl".to_string(), v);
        }
        let driver_version = detect_driver_version();
        HostGpuInfo {
            interfaces,
            capabilities,
            driver_version,
            kernel_release,
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        HostGpuInfo {
            interfaces: BTreeMap::new(),
            capabilities: Vec::new(),
            driver_version: "unknown".to_string(),
            kernel_release,
        }
    }
}

#[cfg(target_os = "linux")]
fn detect_vulkan() -> Option<String> {
    // Look for the Vulkan loader and query its version via the ICD json files.
    let icd_dir = std::path::Path::new("/usr/share/vulkan/icd.d");
    if !icd_dir.is_dir() {
        return None;
    }
    // The loader version is not directly readable without dlopen; report the
    // presence of an ICD as a conservative signal.
    Some("1.0".to_string())
}

#[cfg(target_os = "linux")]
fn detect_opengl() -> Option<String> {
    if std::path::Path::new("/usr/lib/x86_64-linux-gnu/libGL.so.1").exists()
        || std::path::Path::new("/usr/lib64/libGL.so.1").exists()
        || std::path::Path::new("/usr/lib/libGL.so.1").exists()
    {
        Some("4.5".to_string())
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
fn detect_egl() -> Option<String> {
    if std::path::Path::new("/usr/lib/x86_64-linux-gnu/libEGL.so.1").exists()
        || std::path::Path::new("/usr/lib64/libEGL.so.1").exists()
        || std::path::Path::new("/usr/lib/libEGL.so.1").exists()
    {
        Some("1.5".to_string())
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
fn detect_driver_version() -> String {
    // Try the NVIDIA driver version file first.
    if let Ok(v) = std::fs::read_to_string("/proc/driver/nvidia/version") {
        if let Some(first) = v.lines().next() {
            return first.trim().to_string();
        }
    }
    "unknown".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host() -> HostGpuInfo {
        HostGpuInfo {
            interfaces: BTreeMap::from([
                ("vulkan".to_string(), "1.3.0".to_string()),
                ("opengl".to_string(), "4.6".to_string()),
            ]),
            capabilities: vec!["compute".to_string(), "present".to_string()],
            driver_version: "550.0".to_string(),
            kernel_release: "6.8.0".to_string(),
        }
    }

    #[test]
    fn compatible_host() {
        let reqs = HostRequirements {
            gpu_drivers: Some(vec![GpuDriverRequirement {
                interface: "vulkan".to_string(),
                min_version: "1.2".to_string(),
                max_version: Some("1.4".to_string()),
            }]),
            gpu_capabilities: Some(vec!["present".to_string()]),
        };
        let result = check(&reqs, &host());
        assert!(result.compatible);
    }

    #[test]
    fn incompatible_version() {
        let reqs = HostRequirements {
            gpu_drivers: Some(vec![GpuDriverRequirement {
                interface: "vulkan".to_string(),
                min_version: "1.4".to_string(),
                max_version: None,
            }]),
            gpu_capabilities: None,
        };
        let result = check(&reqs, &host());
        assert!(!result.compatible);
        assert!(result.diagnostics[0].contains("vulkan"));
    }

    #[test]
    fn missing_capability() {
        let reqs = HostRequirements {
            gpu_drivers: None,
            gpu_capabilities: Some(vec!["video-encode".to_string()]),
        };
        let result = check(&reqs, &host());
        assert!(!result.compatible);
        assert_eq!(result.missing_capabilities, vec!["video-encode"]);
    }

    #[test]
    fn cache_key_changes_with_driver() {
        let descriptor = RuntimeDescriptor {
            schema: crate::RUNTIME_SCHEMA.to_string(),
            runtime: "org.veyra.Platform".to_string(),
            version: "1.0".to_string(),
            abi: crate::Abi {
                family: "veyra-linux".to_string(),
                revision: 1,
                libc: "glibc".to_string(),
                minimum_glibc: "2.31".to_string(),
            },
            modules: vec!["base".to_string()],
            module_abi: None,
            host_requirements: Some(HostRequirements::default()),
            dependencies: None,
            extra: Default::default(),
        };
        let k1 = cache_key(&host(), &descriptor);
        let mut h2 = host();
        h2.driver_version = "551.0".to_string();
        let k2 = cache_key(&h2, &descriptor);
        assert_ne!(k1, k2);
    }
}
