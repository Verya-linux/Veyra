//! Portable isolation profiles (`execution.md` Section 2.2).

use serde::{Deserialize, Serialize};

use crate::capabilities::Mechanism;

/// Built-in Portable isolation profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PortableProfile {
    None,
    Filesystem,
    Network,
    Full,
}

impl PortableProfile {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "none" => Some(PortableProfile::None),
            "filesystem" => Some(PortableProfile::Filesystem),
            "network" => Some(PortableProfile::Network),
            "full" => Some(PortableProfile::Full),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            PortableProfile::None => "none",
            PortableProfile::Filesystem => "filesystem",
            PortableProfile::Network => "network",
            PortableProfile::Full => "full",
        }
    }

    /// Mechanisms requested by this profile.
    pub fn mechanisms(self) -> Vec<Mechanism> {
        match self {
            PortableProfile::None => Vec::new(),
            PortableProfile::Filesystem => vec![Mechanism::Namespaces],
            PortableProfile::Network => vec![Mechanism::Namespaces],
            PortableProfile::Full => Mechanism::ALL.to_vec(),
        }
    }

    /// Whether network access is restricted by this profile.
    pub fn restricts_network(self) -> bool {
        matches!(self, PortableProfile::Network | PortableProfile::Full)
    }
}

/// A resolved isolation profile: either built-in or repository-provided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IsolationProfile {
    Builtin(PortableProfile),
    /// Repository-provided profile with an explicit mechanism set.
    Repository {
        name: String,
        mechanisms: Vec<Mechanism>,
    },
}

impl IsolationProfile {
    pub fn parse(name: &str) -> Option<Self> {
        if let Some(builtin) = PortableProfile::parse(name) {
            return Some(IsolationProfile::Builtin(builtin));
        }
        None
    }

    pub fn name(&self) -> String {
        match self {
            IsolationProfile::Builtin(p) => p.as_str().to_string(),
            IsolationProfile::Repository { name, .. } => name.clone(),
        }
    }

    pub fn mechanisms(&self) -> Vec<Mechanism> {
        match self {
            IsolationProfile::Builtin(p) => p.mechanisms(),
            IsolationProfile::Repository { mechanisms, .. } => mechanisms.clone(),
        }
    }

    pub fn restricts_network(&self) -> bool {
        match self {
            IsolationProfile::Builtin(p) => p.restricts_network(),
            IsolationProfile::Repository { .. } => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_profiles() {
        assert_eq!(PortableProfile::parse("none"), Some(PortableProfile::None));
        assert_eq!(
            PortableProfile::parse("filesystem"),
            Some(PortableProfile::Filesystem)
        );
        assert_eq!(PortableProfile::parse("unknown"), None);
    }

    #[test]
    fn full_profile_uses_all_mechanisms() {
        let p = PortableProfile::Full;
        assert_eq!(p.mechanisms().len(), Mechanism::ALL.len());
        assert!(p.restricts_network());
    }
}
