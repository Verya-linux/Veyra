//! Host capability inspection and security state (`execution.md` Section 3.2–3.3).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// A sandbox mechanism (`execution.md` Section 3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mechanism {
    Namespaces,
    Seccomp,
    Landlock,
    Cgroups,
    Portal,
}

impl Mechanism {
    pub const ALL: [Mechanism; 5] = [
        Mechanism::Namespaces,
        Mechanism::Seccomp,
        Mechanism::Landlock,
        Mechanism::Cgroups,
        Mechanism::Portal,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Mechanism::Namespaces => "namespaces",
            Mechanism::Seccomp => "seccomp",
            Mechanism::Landlock => "landlock",
            Mechanism::Cgroups => "cgroups",
            Mechanism::Portal => "portal",
        }
    }
}

/// Availability of a mechanism.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MechanismState {
    Available,
    Unavailable,
}

/// The authoritative per-mechanism security state (`execution.md` Section 3.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityState {
    pub mechanisms: BTreeMap<String, MechanismState>,
}

impl SecurityState {
    pub fn new() -> Self {
        let mut mechanisms = BTreeMap::new();
        for m in Mechanism::ALL {
            mechanisms.insert(m.as_str().to_string(), MechanismState::Unavailable);
        }
        SecurityState { mechanisms }
    }

    pub fn set(&mut self, mechanism: Mechanism, state: MechanismState) {
        self.mechanisms
            .insert(mechanism.as_str().to_string(), state);
    }

    pub fn is_available(&self, mechanism: Mechanism) -> bool {
        self.mechanisms
            .get(mechanism.as_str())
            .map(|s| *s == MechanismState::Available)
            .unwrap_or(false)
    }

    /// Derived display label (`execution.md` Section 3.3). Presentation only.
    pub fn derived_label(&self) -> &'static str {
        if self.is_available(Mechanism::Namespaces)
            && self.is_available(Mechanism::Seccomp)
            && self.is_available(Mechanism::Landlock)
            && self.is_available(Mechanism::Cgroups)
            && self.is_available(Mechanism::Portal)
        {
            "S4"
        } else if self.is_available(Mechanism::Namespaces)
            && self.is_available(Mechanism::Seccomp)
            && self.is_available(Mechanism::Landlock)
        {
            "S3"
        } else if self.is_available(Mechanism::Namespaces) && self.is_available(Mechanism::Seccomp)
        {
            "S2"
        } else if self.is_available(Mechanism::Namespaces) {
            "S1"
        } else {
            "S0"
        }
    }

    /// True if no isolation mechanism is available.
    pub fn is_unconfined(&self) -> bool {
        !self.is_available(Mechanism::Namespaces)
    }
}

impl Default for SecurityState {
    fn default() -> Self {
        Self::new()
    }
}

/// Full capability report for the host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityReport {
    pub state: SecurityState,
    /// Whether `bwrap` (Bubblewrap) was found.
    pub bubblewrap: bool,
    /// Whether the host is Linux.
    pub linux: bool,
    /// Human-readable notes about unavailable mechanisms.
    pub notes: Vec<String>,
}

/// Inspect the host and return the available sandbox mechanisms.
pub fn inspect_host() -> CapabilityReport {
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut state = SecurityState::new();
    let mut notes = Vec::new();

    #[cfg(target_os = "linux")]
    {
        let linux = true;
        let bubblewrap = find_in_path("bwrap");

        // Namespaces: check that unprivileged user namespaces are permitted.
        let userns_ok = std::fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone")
            .map(|s| s.trim() == "1")
            .unwrap_or(true);
        let namespaces = bubblewrap && userns_ok;
        if namespaces {
            state.set(Mechanism::Namespaces, MechanismState::Available);
        } else if !bubblewrap {
            notes.push("bubblewrap (bwrap) not found in PATH".to_string());
        } else {
            notes.push("unprivileged user namespaces are disabled".to_string());
        }

        // Seccomp: check the kernel config or the seccomp syscall availability.
        let seccomp = std::path::Path::new("/proc/self/status").is_file()
            && std::fs::read_to_string("/proc/self/status")
                .map(|s| s.contains("Seccomp:"))
                .unwrap_or(false);
        if seccomp {
            state.set(Mechanism::Seccomp, MechanismState::Available);
        } else {
            notes.push("seccomp is not available".to_string());
        }

        // Landlock: check the kernel ABI version file.
        let landlock = std::path::Path::new("/sys/kernel/security/landlock").exists()
            || std::fs::read_to_string("/proc/version")
                .map(|v| {
                    let lower = v.to_lowercase();
                    lower.contains("landlock")
                })
                .unwrap_or(false);
        if landlock {
            state.set(Mechanism::Landlock, MechanismState::Available);
        } else {
            notes.push("landlock is not available".to_string());
        }

        // cgroups v2: check for the unified hierarchy mount.
        let cgroups = std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").exists();
        if cgroups {
            state.set(Mechanism::Cgroups, MechanismState::Available);
        } else {
            notes.push("cgroups v2 is not available".to_string());
        }

        // Portal: check for the xdg-desktop-portal D-Bus service.
        let portal = std::path::Path::new("/usr/share/dbus-1/services")
            .read_dir()
            .map(|mut d| {
                d.any(|e| {
                    e.ok()
                        .map(|e| {
                            e.file_name()
                                .to_string_lossy()
                                .starts_with("org.freedesktop.portal")
                        })
                        .unwrap_or(false)
                })
            })
            .unwrap_or(false);
        if portal {
            state.set(Mechanism::Portal, MechanismState::Available);
        } else {
            notes.push("xdg-desktop-portal is not available".to_string());
        }

        CapabilityReport {
            state,
            bubblewrap,
            linux,
            notes,
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        notes.push("sandbox mechanisms are only available on Linux".to_string());
        CapabilityReport {
            state,
            bubblewrap: false,
            linux: false,
            notes,
        }
    }
}

#[cfg(target_os = "linux")]
fn find_in_path(name: &str) -> bool {
    if let Ok(path) = std::env::var("PATH") {
        for dir in path.split(':') {
            let candidate = std::path::Path::new(dir).join(name);
            if candidate.is_file() {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derived_labels() {
        let mut s = SecurityState::new();
        assert_eq!(s.derived_label(), "S0");
        s.set(Mechanism::Namespaces, MechanismState::Available);
        assert_eq!(s.derived_label(), "S1");
        s.set(Mechanism::Seccomp, MechanismState::Available);
        assert_eq!(s.derived_label(), "S2");
        s.set(Mechanism::Landlock, MechanismState::Available);
        assert_eq!(s.derived_label(), "S3");
        s.set(Mechanism::Cgroups, MechanismState::Available);
        s.set(Mechanism::Portal, MechanismState::Available);
        assert_eq!(s.derived_label(), "S4");
    }

    #[test]
    fn independent_mechanisms() {
        let mut s = SecurityState::new();
        s.set(Mechanism::Namespaces, MechanismState::Available);
        s.set(Mechanism::Landlock, MechanismState::Available);
        // Seccomp missing: the derived label is S1, but the mechanism set is
        // authoritative.
        assert_eq!(s.derived_label(), "S1");
        assert!(s.is_available(Mechanism::Landlock));
        assert!(!s.is_available(Mechanism::Seccomp));
    }
}
