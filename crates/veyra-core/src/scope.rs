//! Installation scopes and their storage roots.

use std::path::PathBuf;

/// Installation scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Per-user installation (`~/.local/share/veyra` on Linux).
    User,
    /// System-wide installation (`/var/lib/veyra` on Linux).
    System,
}

impl Scope {
    /// Root directory of the scope.
    ///
    /// The `VEYRA_HOME` environment variable overrides the user scope root,
    /// which is useful for tests and portable setups.
    pub fn root(self) -> PathBuf {
        match self {
            Scope::User => {
                if let Some(home) = std::env::var_os("VEYRA_HOME") {
                    return PathBuf::from(home);
                }
                dirs::data_dir()
                    .unwrap_or_else(|| PathBuf::from("."))
                    .join("veyra")
            }
            Scope::System => {
                if let Some(home) = std::env::var_os("VEYRA_SYSTEM_HOME") {
                    return PathBuf::from(home);
                }
                #[cfg(unix)]
                {
                    PathBuf::from("/var/lib/veyra")
                }
                #[cfg(not(unix))]
                {
                    dirs::data_dir()
                        .unwrap_or_else(|| PathBuf::from("."))
                        .join("veyra-system")
                }
            }
        }
    }

    pub fn objects_dir(self) -> PathBuf {
        self.root().join("objects").join("sha256")
    }

    pub fn applications_dir(self) -> PathBuf {
        self.root().join("applications")
    }

    pub fn runtimes_dir(self) -> PathBuf {
        self.root().join("runtimes")
    }

    pub fn repositories_dir(self) -> PathBuf {
        self.root().join("repositories")
    }

    pub fn state_dir(self) -> PathBuf {
        self.root().join("state")
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Scope::User => "user",
            Scope::System => "system",
        }
    }
}
