//! cgroups v2 resource control (`execution.md` Section 7).
//!
//! Two strategies are supported:
//!
//! 1. **systemd user scope** — when `systemd-run --user` is available, Veyra
//!    wraps the command in a transient scope with `MemoryMax`, `TasksMax`, and
//!    `CPUQuota` properties. This is the normal path on systemd hosts.
//! 2. **Direct cgroup** — when a delegated cgroup directory is writable (for
//!    example inside a container), Veyra creates a scope directory, writes the
//!    limits, and moves the child process into it.

use std::path::{Path, PathBuf};
use std::process::Command;

use veyra_core::error::{Result, VeyraError};
use veyra_manifest::Resources;

/// How the cgroup scope is applied.
#[derive(Debug)]
pub enum CgroupMode {
    /// Wrap the command with `systemd-run --user --scope`.
    Systemd { properties: Vec<String> },
    /// Create a cgroup directory and attach the child process.
    Direct { path: PathBuf },
}

/// A transient cgroup v2 scope for one application run.
#[derive(Debug)]
pub struct CgroupScope {
    pub mode: CgroupMode,
}

impl CgroupScope {
    /// Create a scope and apply the given resource limits.
    ///
    /// Returns `Ok(None)` when cgroups v2 is unavailable; the caller is
    /// responsible for reporting the reduced security state.
    pub fn create(limits: &Resources) -> Result<Option<Self>> {
        if systemd_user_available() {
            let mut properties = Vec::new();
            if let Some(memory) = limits.memory_max_bytes {
                properties.push(format!("MemoryMax={memory}"));
            }
            if let Some(pids) = limits.pids_max {
                properties.push(format!("TasksMax={pids}"));
            }
            if let Some(percent) = limits.cpu_max_percent {
                properties.push(format!("CPUQuota={percent}%"));
            }
            return Ok(Some(CgroupScope {
                mode: CgroupMode::Systemd { properties },
            }));
        }

        let Some(root) = crate::capabilities::cgroup_root() else {
            return Ok(None);
        };
        enable_controllers(&root);
        let name = format!("veyra-{}-{}", std::process::id(), unique_suffix());
        let path = root.join(&name);
        std::fs::create_dir(&path).map_err(|source| VeyraError::Io {
            path: path.clone(),
            source,
        })?;
        let scope = CgroupScope {
            mode: CgroupMode::Direct { path },
        };
        if let Err(e) = scope.apply_direct_limits(limits) {
            let _ = std::fs::remove_dir(scope.path());
            return Err(e);
        }
        Ok(Some(scope))
    }

    /// Path of the cgroup directory for the direct strategy.
    pub fn path(&self) -> &Path {
        match &self.mode {
            CgroupMode::Direct { path } => path,
            CgroupMode::Systemd { .. } => Path::new(""),
        }
    }

    /// Prefix arguments to prepend to the command, if any.
    pub fn command_prefix(&self) -> Vec<String> {
        match &self.mode {
            CgroupMode::Systemd { properties } => {
                let mut args = vec![
                    "--user".to_string(),
                    "--scope".to_string(),
                    "--quiet".to_string(),
                ];
                for prop in properties {
                    args.push("-p".to_string());
                    args.push(prop.clone());
                }
                args.push("--".to_string());
                args
            }
            CgroupMode::Direct { .. } => Vec::new(),
        }
    }

    fn apply_direct_limits(&self, limits: &Resources) -> Result<()> {
        let path = self.path();
        if let Some(memory) = limits.memory_max_bytes {
            write_control(path, "memory.max", &memory.to_string())?;
        }
        if let Some(pids) = limits.pids_max {
            write_control(path, "pids.max", &pids.to_string())?;
        }
        if let Some(percent) = limits.cpu_max_percent {
            let period = 100_000u64;
            let quota = period * percent as u64 / 100;
            write_control(path, "cpu.max", &format!("{quota} {period}"))?;
        }
        Ok(())
    }

    /// Move a process into the scope (direct strategy only).
    pub fn attach(&self, pid: u32) -> Result<()> {
        match &self.mode {
            CgroupMode::Direct { path } => {
                write_control(path, "cgroup.procs", &pid.to_string())
            }
            CgroupMode::Systemd { .. } => Ok(()),
        }
    }

    /// Kill all processes in the scope and remove it (direct strategy only).
    pub fn cleanup(self) {
        if let CgroupMode::Direct { path } = self.mode {
            let _ = std::fs::write(path.join("cgroup.kill"), "1");
            let _ = std::fs::remove_dir(&path);
        }
    }
}

/// Returns true if `systemd-run --user` can be used.
pub fn systemd_user_available() -> bool {
    let has_systemd_run = std::env::var("PATH")
        .map(|path| {
            path.split(':')
                .any(|dir| Path::new(dir).join("systemd-run").is_file())
        })
        .unwrap_or(false);
    if !has_systemd_run {
        return false;
    }
    // `systemctl --user is-system-running` returns "running" or "degraded"
    // when the user manager is reachable.
    Command::new("systemctl")
        .args(["--user", "is-system-running"])
        .output()
        .map(|out| {
            let text = String::from_utf8_lossy(&out.stdout);
            let text = text.trim();
            text == "running" || text == "degraded"
        })
        .unwrap_or(false)
}

fn write_control(dir: &Path, file: &str, value: &str) -> Result<()> {
    let path = dir.join(file);
    std::fs::write(&path, value).map_err(|source| VeyraError::Io {
        path,
        source,
    })
}

fn enable_controllers(root: &Path) {
    let subtree = root.join("cgroup.subtree_control");
    if !subtree.is_file() {
        return;
    }
    let current = std::fs::read_to_string(&subtree).unwrap_or_default();
    let mut to_add = Vec::new();
    for controller in ["memory", "pids", "cpu"] {
        if !current.split_whitespace().any(|c| c == controller) {
            to_add.push(format!("+{controller}"));
        }
    }
    if !to_add.is_empty() {
        let _ = std::fs::write(&subtree, to_add.join(" "));
    }
}

fn unique_suffix() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}
