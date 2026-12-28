//! Execution engine: builds and runs the sandboxed or portable command
//! (`execution.md` Section 3 and Section 5).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};

use veyra_core::error::{Result, VeyraError};
use veyra_manifest::permissions::{Access, PermissionState, Permissions};
use veyra_manifest::{ApplicationManifest, ExecutionMode};

use crate::capabilities::{CapabilityReport, Mechanism, MechanismState, SecurityState};
use crate::profile::{IsolationProfile, PortableProfile};
use crate::seccomp::SeccompFilter;

/// Runtime module directories exposed at their standard root paths.
const RUNTIME_ROOT_DIRS: &[&str] = &["bin", "sbin", "lib", "lib64", "usr", "etc", "share"];

/// File descriptor number used to pass the seccomp filter to bubblewrap.
const SECCOMP_FD: i32 = 100;

/// A request to execute an application.
#[derive(Debug, Clone)]
pub struct ExecutionRequest {
    pub app_root: PathBuf,
    pub data_dir: PathBuf,
    pub manifest: ApplicationManifest,
    pub permissions: Permissions,
    pub mode: ExecutionMode,
    pub portable_profile: PortableProfile,
    pub runtime_modules: Vec<PathBuf>,
    pub args: Vec<String>,
    pub host: CapabilityReport,
}

/// A planned execution: the command to run and the security state that will
/// actually be applied.
#[derive(Debug, Clone)]
pub struct ExecutionPlan {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub security_state: SecurityState,
    pub warnings: Vec<String>,
    pub sandboxed: bool,
    /// Seccomp BPF program to apply, if any.
    pub seccomp: Option<Vec<u8>>,
    /// Landlock rules to apply inside the sandbox, if any.
    pub landlock: Option<LandlockRules>,
    /// Whether to create a cgroups v2 scope for the run.
    pub cgroups: bool,
    /// D-Bus proxy to start before execution, if name-level filtering applies.
    pub dbus_proxy: Option<crate::host::DbusProxySpec>,
}

/// Landlock rules expressed in sandbox-visible paths.
#[derive(Debug, Clone, Default)]
pub struct LandlockRules {
    pub ro: Vec<String>,
    pub rw: Vec<String>,
}

/// The result of running an application.
#[derive(Debug, Clone)]
pub struct ExecutionResult {
    pub status: ExitStatus,
    pub security_state: SecurityState,
    pub warnings: Vec<String>,
}

/// The sandbox engine.
#[derive(Debug, Clone, Default)]
pub struct SandboxEngine;

impl SandboxEngine {
    pub fn new() -> Self {
        SandboxEngine
    }

    /// Build an execution plan without running it.
    pub fn plan(&self, request: &ExecutionRequest) -> Result<ExecutionPlan> {
        let mut warnings = Vec::new();

        // Check the requested mode is supported by the manifest.
        if !request.manifest.execution.supported.contains(&request.mode) {
            return Err(VeyraError::ModeUnsupported(format!(
                "mode {:?} is not listed in execution.supported",
                request.mode
            )));
        }

        let entrypoint = request.manifest.entrypoint.clone();
        let command_rel = &entrypoint.command;

        match request.mode {
            ExecutionMode::Sandbox => {
                self.plan_sandbox(request, command_rel, &mut warnings)
            }
            ExecutionMode::Portable => {
                self.plan_portable(request, command_rel, &mut warnings)
            }
        }
    }

    fn plan_sandbox(
        &self,
        request: &ExecutionRequest,
        command_rel: &str,
        warnings: &mut Vec<String>,
    ) -> Result<ExecutionPlan> {
        if !request.host.linux || !request.host.bubblewrap {
            return Err(VeyraError::SandboxUnavailable(
                "bubblewrap (bwrap) is required for sandbox mode and was not found".to_string(),
            ));
        }

        let mut args: Vec<String> = Vec::new();
        args.push("--unshare-all".to_string());
        args.push("--die-with-parent".to_string());
        args.push("--new-session".to_string());

        // Filesystem view.
        args.push("--ro-bind".to_string());
        args.push(request.app_root.display().to_string());
        args.push("/app".to_string());

        for (i, module_dir) in request.runtime_modules.iter().enumerate() {
            args.push("--ro-bind".to_string());
            args.push(module_dir.display().to_string());
            args.push(format!("/runtime/module-{i}"));
            // Expose the module's userland directories at their standard
            // locations so the application sees the Runtime, not the host.
            for sub in RUNTIME_ROOT_DIRS {
                let src = module_dir.join(sub);
                if src.is_dir() {
                    args.push("--ro-bind".to_string());
                    args.push(src.display().to_string());
                    args.push(format!("/{sub}"));
                }
            }
        }

        args.push("--bind".to_string());
        args.push(request.data_dir.display().to_string());
        args.push("/data".to_string());

        args.push("--tmpfs".to_string());
        args.push("/tmp".to_string());
        args.push("--proc".to_string());
        args.push("/proc".to_string());
        args.push("--dev".to_string());
        args.push("/dev".to_string());

        // Permissions.
        let perms = &request.permissions;

        // Network: --unshare-all already removes network. If internet or local
        // network is allowed, we would need to share the network namespace.
        let network_allowed = perms.network.internet != PermissionState::Deny
            || perms.network.local_network != PermissionState::Deny;
        if network_allowed {
            // Replace --unshare-all with explicit unshares so the network
            // namespace is shared.
            args.retain(|a| a != "--unshare-all");
            args.push("--unshare-pid".to_string());
            args.push("--unshare-ipc".to_string());
            args.push("--unshare-uts".to_string());
            args.push("--unshare-cgroup-try".to_string());
        }

        // Display, audio, D-Bus, portal, and camera/USB host integration.
        let host_integration = crate::host::HostIntegration::resolve(perms);
        for (host_path, sandbox_path, writable) in &host_integration.binds {
            args.push(if *writable {
                "--bind".to_string()
            } else {
                "--ro-bind".to_string()
            });
            args.push(host_path.display().to_string());
            args.push(sandbox_path.clone());
        }
        warnings.extend(host_integration.warnings.iter().cloned());

        // Filesystem grants.
        for grant in &perms.filesystem {
            if grant.state == PermissionState::Deny {
                continue;
            }
            let host_path = resolve_grant_path(&grant.path);
            if !host_path.exists() {
                warnings.push(format!("filesystem grant does not exist: {}", grant.path));
                continue;
            }
            let writable = grant.access.contains(&Access::Write);
            args.push(if writable {
                "--bind".to_string()
            } else {
                "--ro-bind".to_string()
            });
            args.push(host_path.display().to_string());
            args.push(host_path.display().to_string());
        }

        // Devices.
        if perms.devices.gpu != PermissionState::Deny {
            let dri = Path::new("/dev/dri");
            if dri.exists() {
                args.push("--dev-bind".to_string());
                args.push(dri.display().to_string());
                args.push("/dev/dri".to_string());
            } else {
                warnings.push("GPU device /dev/dri not found".to_string());
            }
        }

        // Seccomp: pass a BPF filter to bubblewrap when the host supports it.
        // This must be added before the `--` separator so bwrap parses it as
        // an option rather than as an argument to the application.
        let seccomp = if request.host.state.is_available(Mechanism::Seccomp) {
            let filter = SeccompFilter::default_filter();
            args.push("--seccomp".to_string());
            args.push(SECCOMP_FD.to_string());
            Some(filter.bytes().to_vec())
        } else {
            None
        };

        // Landlock: run the helper inside the sandbox to apply a filesystem
        // ruleset before exec'ing the application. The helper is bound into
        // the sandbox at /veyra-sandbox-helper.
        let landlock = if request.host.state.is_available(Mechanism::Landlock) {
            if let Some(helper) = find_sandbox_helper() {
                args.push("--ro-bind".to_string());
                args.push(helper.display().to_string());
                args.push("/veyra-sandbox-helper".to_string());
                Some(build_landlock_rules(request))
            } else {
                warnings.push(
                    "landlock is available but veyra-sandbox-helper was not found; landlock is not applied"
                        .to_string(),
                );
                None
            }
        } else {
            None
        };

        args.push("--chdir".to_string());
        args.push("/app".to_string());
        args.push("--".to_string());
        if let Some(rules) = &landlock {
            args.push("/veyra-sandbox-helper".to_string());
            for path in &rules.ro {
                args.push("--ro".to_string());
                args.push(path.clone());
            }
            for path in &rules.rw {
                args.push("--rw".to_string());
                args.push(path.clone());
            }
            args.push("--".to_string());
        }
        args.push(format!("/app/{command_rel}"));
        args.extend(request.args.iter().cloned());

        let mut env = BTreeMap::new();
        env.insert("APP_ROOT".to_string(), "/app".to_string());
        env.insert("APP_DATA".to_string(), "/data".to_string());
        env.insert("APP_ID".to_string(), request.manifest.id.clone());
        env.insert("APP_VERSION".to_string(), request.manifest.version.clone());
        for (key, value) in &host_integration.env {
            env.insert(key.clone(), value.clone());
        }

        let security_state = effective_state(&request.host, ExecutionMode::Sandbox, None);

        Ok(ExecutionPlan {
            program: PathBuf::from("bwrap"),
            args,
            env,
            security_state,
            warnings: warnings.clone(),
            sandboxed: true,
            seccomp,
            landlock,
            cgroups: request.host.state.is_available(Mechanism::Cgroups),
            dbus_proxy: host_integration.dbus_proxy.clone(),
        })
    }

    fn plan_portable(
        &self,
        request: &ExecutionRequest,
        command_rel: &str,
        warnings: &mut Vec<String>,
    ) -> Result<ExecutionPlan> {
        let profile = request.portable_profile;
        if profile == PortableProfile::None {
            warnings.push(
                "portable mode is running unconfined: no filesystem, network, or device isolation"
                    .to_string(),
            );
        }

        let security_state =
            effective_state(&request.host, ExecutionMode::Portable, Some(profile));

        // If the profile requests isolation and the host supports it, use
        // bubblewrap with the corresponding subset.
        let wants_isolation = profile != PortableProfile::None;
        if wants_isolation && request.host.linux && request.host.bubblewrap {
            let mut args: Vec<String> = Vec::new();
            args.push("--die-with-parent".to_string());
            args.push("--new-session".to_string());
            if profile.restricts_network() {
                args.push("--unshare-net".to_string());
            }
            args.push("--unshare-pid".to_string());
            args.push("--unshare-ipc".to_string());
            args.push("--unshare-uts".to_string());
            args.push("--ro-bind".to_string());
            args.push(request.app_root.display().to_string());
            args.push("/app".to_string());
            for (i, module_dir) in request.runtime_modules.iter().enumerate() {
                args.push("--ro-bind".to_string());
                args.push(module_dir.display().to_string());
                args.push(format!("/runtime/module-{i}"));
                for sub in RUNTIME_ROOT_DIRS {
                    let src = module_dir.join(sub);
                    if src.is_dir() {
                        args.push("--ro-bind".to_string());
                        args.push(src.display().to_string());
                        args.push(format!("/{sub}"));
                    }
                }
            }
            args.push("--bind".to_string());
            args.push(request.data_dir.display().to_string());
            args.push("/data".to_string());
            args.push("--tmpfs".to_string());
            args.push("/tmp".to_string());
            args.push("--proc".to_string());
            args.push("/proc".to_string());
            args.push("--dev".to_string());
            args.push("/dev".to_string());

            let seccomp = if request.host.state.is_available(Mechanism::Seccomp) {
                let filter = SeccompFilter::default_filter();
                args.push("--seccomp".to_string());
                args.push(SECCOMP_FD.to_string());
                Some(filter.bytes().to_vec())
            } else {
                None
            };

            args.push("--chdir".to_string());
            args.push("/app".to_string());
            args.push("--".to_string());
            args.push(format!("/app/{command_rel}"));
            args.extend(request.args.iter().cloned());

            let mut env = BTreeMap::new();
            env.insert("APP_ROOT".to_string(), "/app".to_string());
            env.insert("APP_DATA".to_string(), "/data".to_string());
            env.insert("APP_ID".to_string(), request.manifest.id.clone());
            env.insert("APP_VERSION".to_string(), request.manifest.version.clone());

            return Ok(ExecutionPlan {
                program: PathBuf::from("bwrap"),
                args,
                env,
                security_state,
                warnings: warnings.clone(),
                sandboxed: true,
                seccomp,
                landlock: None,
                cgroups: false,
                dbus_proxy: None,
            });
        }

        if wants_isolation && !(request.host.linux && request.host.bubblewrap) {
            warnings.push(
                "requested portable isolation is unavailable on this host; running unconfined"
                    .to_string(),
            );
        }

        // Unconfined portable execution.
        let command = request.app_root.join(command_rel);
        let mut env = BTreeMap::new();
        env.insert(
            "APP_ROOT".to_string(),
            request.app_root.display().to_string(),
        );
        env.insert("APP_DATA".to_string(), request.data_dir.display().to_string());
        env.insert("APP_ID".to_string(), request.manifest.id.clone());
        env.insert("APP_VERSION".to_string(), request.manifest.version.clone());

        Ok(ExecutionPlan {
            program: command,
            args: request.args.clone(),
            env,
            security_state,
            warnings: warnings.clone(),
            sandboxed: false,
            seccomp: None,
            landlock: None,
            cgroups: false,
            dbus_proxy: None,
        })
    }

    /// Execute the request and return the exit status.
    pub fn execute(&self, request: &ExecutionRequest) -> Result<ExecutionResult> {
        let plan = self.plan(request)?;
        #[cfg(target_os = "linux")]
        let seccomp_fd = plan.seccomp.as_ref().and_then(|f| seccomp_memfd(f));

        // D-Bus name-level filtering: start xdg-dbus-proxy before the sandbox
        // so the proxy socket exists when bubblewrap binds it.
        #[cfg(target_os = "linux")]
        let _dbus_proxy = match &plan.dbus_proxy {
            Some(spec) => match DbusProxyGuard::start(spec) {
                Ok(guard) => Some(guard),
                Err(e) => {
                    eprintln!("warning: xdg-dbus-proxy could not be started: {e}");
                    None
                }
            },
            None => None,
        };

        // cgroups v2: create a scope. With systemd, the command is wrapped in
        // `systemd-run --user --scope`; otherwise the child is attached to a
        // directly created cgroup directory.
        #[cfg(target_os = "linux")]
        let cgroup = if plan.cgroups {
            let limits = request.manifest.resources.clone().unwrap_or_default();
            match crate::cgroups::CgroupScope::create(&limits) {
                Ok(scope) => scope,
                Err(e) => {
                    eprintln!("warning: cgroups v2 scope could not be created: {e}");
                    None
                }
            }
        } else {
            None
        };

        let mut command = build_command_with_seccomp(&plan, {
            #[cfg(target_os = "linux")]
            {
                seccomp_fd
            }
            #[cfg(not(target_os = "linux"))]
            {
                None
            }
        });

        #[cfg(target_os = "linux")]
        if let Some(scope) = &cgroup {
            match &scope.mode {
                crate::cgroups::CgroupMode::Systemd { .. } => {
                    // Rebuild the command as `systemd-run --user --scope ... -- <program> <args>`.
                    let mut wrapped = Command::new("systemd-run");
                    wrapped.args(scope.command_prefix());
                    wrapped.arg(&plan.program);
                    wrapped.args(&plan.args);
                    for (k, v) in &plan.env {
                        wrapped.env(k, v);
                    }
                    command = wrapped;
                }
                crate::cgroups::CgroupMode::Direct { path } => {
                    use std::os::unix::process::CommandExt;
                    let cgroup_path = path.clone();
                    unsafe {
                        command.pre_exec(move || {
                            let pid = libc::getpid();
                            let procs = cgroup_path.join("cgroup.procs");
                            if let Ok(mut f) =
                                std::fs::OpenOptions::new().write(true).open(&procs)
                            {
                                use std::io::Write;
                                let _ = write!(f, "{pid}");
                            }
                            Ok(())
                        });
                    }
                }
            }
        }

        let status = command.status().map_err(|e| {
            VeyraError::HostIntegrationError(format!(
                "failed to execute {}: {e}",
                plan.program.display()
            ))
        })?;
        #[cfg(target_os = "linux")]
        if let Some(fd) = seccomp_fd {
            unsafe {
                libc::close(fd);
            }
        }
        #[cfg(target_os = "linux")]
        if let Some(scope) = cgroup {
            scope.cleanup();
        }
        Ok(ExecutionResult {
            status,
            security_state: plan.security_state,
            warnings: plan.warnings,
        })
    }
}

/// Build a `std::process::Command` from an execution plan.
pub fn build_command(plan: &ExecutionPlan) -> Command {
    build_command_with_seccomp(plan, None)
}

/// Build a command, optionally wiring a seccomp filter fd to `SECCOMP_FD`.
pub fn build_command_with_seccomp(plan: &ExecutionPlan, seccomp_fd: Option<i32>) -> Command {
    let mut command = Command::new(&plan.program);
    command.args(&plan.args);
    for (k, v) in &plan.env {
        command.env(k, v);
    }
    #[cfg(target_os = "linux")]
    if let Some(fd) = seccomp_fd {
        use std::os::unix::process::CommandExt;
        unsafe {
            command.pre_exec(move || {
                if libc::dup2(fd, SECCOMP_FD) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let flags = libc::fcntl(SECCOMP_FD, libc::F_GETFD);
                if flags >= 0 {
                    libc::fcntl(SECCOMP_FD, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
                }
                Ok(())
            });
        }
    }
    let _ = seccomp_fd;
    command
}

/// Runs `xdg-dbus-proxy` for the duration of a sandboxed execution.
#[cfg(target_os = "linux")]
struct DbusProxyGuard {
    child: std::process::Child,
    socket_path: PathBuf,
}

#[cfg(target_os = "linux")]
impl DbusProxyGuard {
    fn start(spec: &crate::host::DbusProxySpec) -> Result<Self> {
        if spec.socket_path.exists() {
            let _ = std::fs::remove_file(&spec.socket_path);
        }
        let child = Command::new("xdg-dbus-proxy")
            .args(spec.command_args())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|e| {
                VeyraError::HostIntegrationError(format!("failed to start xdg-dbus-proxy: {e}"))
            })?;
        let mut guard = DbusProxyGuard {
            child,
            socket_path: spec.socket_path.clone(),
        };
        // Wait briefly for the proxy socket to appear.
        for _ in 0..100 {
            if guard.socket_path.exists() {
                return Ok(guard);
            }
            if let Ok(Some(status)) = guard.child.try_wait() {
                return Err(VeyraError::HostIntegrationError(format!(
                    "xdg-dbus-proxy exited early with {status}"
                )));
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        Err(VeyraError::HostIntegrationError(
            "xdg-dbus-proxy did not create its socket".to_string(),
        ))
    }
}

#[cfg(target_os = "linux")]
impl Drop for DbusProxyGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

/// Create a memfd containing the seccomp filter and return its raw fd.
#[cfg(target_os = "linux")]
fn seccomp_memfd(filter: &[u8]) -> Option<i32> {
    use std::io::{Seek, Write};
    use std::os::unix::io::{FromRawFd, IntoRawFd};

    let name = std::ffi::CString::new("veyra-seccomp").ok()?;
    let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    if file.write_all(filter).is_err() {
        return None;
    }
    if file.seek(std::io::SeekFrom::Start(0)).is_err() {
        return None;
    }
    Some(file.into_raw_fd())
}

/// Compute the security state that will actually be applied.
pub fn effective_state(
    host: &CapabilityReport,
    mode: ExecutionMode,
    profile: Option<PortableProfile>,
) -> SecurityState {
    let mut state = SecurityState::new();

    match mode {
        ExecutionMode::Sandbox => {
            if host.linux && host.bubblewrap && host.state.is_available(Mechanism::Namespaces) {
                state.set(Mechanism::Namespaces, MechanismState::Available);
            }
            // Seccomp is applied via bubblewrap --seccomp when the host supports it.
            if host.linux
                && host.bubblewrap
                && host.state.is_available(Mechanism::Seccomp)
                && state.is_available(Mechanism::Namespaces)
            {
                state.set(Mechanism::Seccomp, MechanismState::Available);
            }
            // Landlock is applied by veyra-sandbox-helper inside the sandbox.
            if host.linux
                && host.bubblewrap
                && host.state.is_available(Mechanism::Landlock)
                && state.is_available(Mechanism::Namespaces)
                && find_sandbox_helper().is_some()
            {
                state.set(Mechanism::Landlock, MechanismState::Available);
            }
            // cgroups v2 resource control is applied when delegation is available.
            if host.linux
                && host.state.is_available(Mechanism::Cgroups)
                && state.is_available(Mechanism::Namespaces)
            {
                state.set(Mechanism::Cgroups, MechanismState::Available);
            }
            if host.state.is_available(Mechanism::Portal) {
                state.set(Mechanism::Portal, MechanismState::Available);
            }
        }
        ExecutionMode::Portable => {
            let profile = profile.unwrap_or(PortableProfile::None);
            for mechanism in profile.mechanisms() {
                if host.state.is_available(mechanism) {
                    state.set(mechanism, MechanismState::Available);
                }
            }
            if profile != PortableProfile::None && host.state.is_available(Mechanism::Portal) {
                state.set(Mechanism::Portal, MechanismState::Available);
            }
        }
    }
    state
}

/// Locate the `veyra-sandbox-helper` binary.
///
/// Search order: `VEYRA_SANDBOX_HELPER` env var, next to the current
/// executable, then `PATH`.
fn find_sandbox_helper() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("VEYRA_SANDBOX_HELPER") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Some(path);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join("veyra-sandbox-helper");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    if let Ok(path) = std::env::var("PATH") {
        for dir in path.split(':') {
            let candidate = Path::new(dir).join("veyra-sandbox-helper");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Build the Landlock rules for a sandboxed application.
///
/// Paths are expressed as they appear inside the sandbox.
fn build_landlock_rules(request: &ExecutionRequest) -> LandlockRules {
    let mut rules = LandlockRules::default();
    // The application root and Runtime are read-only.
    rules.ro.push("/app".to_string());
    rules.ro.push("/runtime".to_string());
    for sub in RUNTIME_ROOT_DIRS {
        rules.ro.push(format!("/{sub}"));
    }
    // The data directory and /tmp are writable.
    rules.rw.push("/data".to_string());
    rules.rw.push("/tmp".to_string());
    // /proc and /dev are needed by most applications.
    rules.ro.push("/proc".to_string());
    rules.ro.push("/dev".to_string());
    // Display, audio, D-Bus, portal, and device paths exposed by host
    // integration are allowed read-only (or read-write for devices).
    let host_integration = crate::host::HostIntegration::resolve(&request.permissions);
    for (_, sandbox_path, writable) in &host_integration.binds {
        if *writable {
            rules.rw.push(sandbox_path.clone());
        } else {
            rules.ro.push(sandbox_path.clone());
        }
    }
    // Filesystem grants.
    for grant in &request.permissions.filesystem {
        if grant.state == PermissionState::Deny {
            continue;
        }
        let host_path = resolve_grant_path(&grant.path);
        let sandbox_path = host_path.display().to_string();
        if grant.access.contains(&Access::Write) {
            rules.rw.push(sandbox_path);
        } else {
            rules.ro.push(sandbox_path);
        }
    }
    rules
}

fn resolve_grant_path(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("xdg:") {
        let token = rest.split('/').next().unwrap_or("");
        let base = match token {
            "documents" => dirs_documents(),
            "downloads" => dirs_downloads(),
            "pictures" => dirs_pictures(),
            "music" => dirs_music(),
            "videos" => dirs_videos(),
            _ => None,
        };
        if let Some(base) = base {
            let suffix = rest.strip_prefix(token).unwrap_or("");
            return base.join(suffix.trim_start_matches('/'));
        }
    }
    PathBuf::from(path)
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

fn dirs_documents() -> Option<PathBuf> {
    home().map(|h| h.join("Documents"))
}
fn dirs_downloads() -> Option<PathBuf> {
    home().map(|h| h.join("Downloads"))
}
fn dirs_pictures() -> Option<PathBuf> {
    home().map(|h| h.join("Pictures"))
}
fn dirs_music() -> Option<PathBuf> {
    home().map(|h| h.join("Music"))
}
fn dirs_videos() -> Option<PathBuf> {
    home().map(|h| h.join("Videos"))
}

/// Parse a portable profile name into an isolation profile.
pub fn parse_profile(name: &str) -> Result<IsolationProfile> {
    IsolationProfile::parse(name).ok_or_else(|| {
        VeyraError::Validation(format!(
            "unknown isolation profile '{name}'; expected none, filesystem, network, or full"
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capabilities::{CapabilityReport, Mechanism, MechanismState};

    fn host_with(bubblewrap: bool, namespaces: bool) -> CapabilityReport {
        let mut state = SecurityState::new();
        if namespaces {
            state.set(Mechanism::Namespaces, MechanismState::Available);
        }
        CapabilityReport {
            state,
            bubblewrap,
            linux: true,
            notes: Vec::new(),
        }
    }

    #[test]
    fn effective_state_sandbox_requires_bubblewrap() {
        let host = host_with(true, true);
        let s = effective_state(&host, ExecutionMode::Sandbox, None);
        assert!(s.is_available(Mechanism::Namespaces));
        let host = host_with(false, true);
        let s = effective_state(&host, ExecutionMode::Sandbox, None);
        assert!(!s.is_available(Mechanism::Namespaces));
    }

    #[test]
    fn effective_state_portable_none_is_unconfined() {
        let host = host_with(true, true);
        let s = effective_state(&host, ExecutionMode::Portable, Some(PortableProfile::None));
        assert!(s.is_unconfined());
    }

    #[test]
    fn effective_state_portable_full_uses_host_mechanisms() {
        let host = host_with(true, true);
        let s = effective_state(&host, ExecutionMode::Portable, Some(PortableProfile::Full));
        assert!(s.is_available(Mechanism::Namespaces));
    }
}
