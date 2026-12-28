//! Host integration for the sandbox (`execution.md` Section 4).
//!
//! Translates the declared permissions into bubblewrap bind mounts and
//! environment variables for Wayland, X11, PipeWire audio, D-Bus, the desktop
//! portal, and camera/USB devices.

use std::path::{Path, PathBuf};

use veyra_manifest::permissions::{PermissionState, Permissions};

/// D-Bus proxy configuration for name-level filtering.
///
/// When `xdg-dbus-proxy` is available, the sandbox receives a filtered proxy
/// socket instead of the raw session bus socket. Only the declared names are
/// reachable through the proxy (`--talk=<name>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbusProxySpec {
    /// Real session bus address (host side).
    pub address: String,
    /// Host path of the proxy socket that is bound into the sandbox.
    pub socket_path: PathBuf,
    /// Sandbox path of the proxy socket.
    pub sandbox_path: String,
    /// D-Bus names the application may talk to.
    pub allowed_names: Vec<String>,
}

impl DbusProxySpec {
    /// Arguments for `xdg-dbus-proxy`, excluding the program name.
    ///
    /// `xdg-dbus-proxy` expects `ADDRESS PATH` first, then proxy options such
    /// as `--filter` and `--talk=<name>`.
    pub fn command_args(&self) -> Vec<String> {
        let mut args = vec![
            self.address.clone(),
            self.socket_path.display().to_string(),
            "--filter".to_string(),
        ];
        for name in &self.allowed_names {
            args.push(format!("--talk={name}"));
        }
        args
    }
}

/// Host paths and environment variables to expose inside the sandbox.
#[derive(Debug, Clone, Default)]
pub struct HostIntegration {
    /// (host path, sandbox path, writable)
    pub binds: Vec<(PathBuf, String, bool)>,
    /// Environment variables to set for the application.
    pub env: Vec<(String, String)>,
    /// Human-readable notes about unavailable host features.
    pub warnings: Vec<String>,
    /// D-Bus proxy to start before execution, if name-level filtering applies.
    pub dbus_proxy: Option<DbusProxySpec>,
}

impl HostIntegration {
    /// Resolve host integration for the given permissions.
    pub fn resolve(perms: &Permissions) -> Self {
        let mut out = HostIntegration::default();
        let runtime_dir = std::env::var("XDG_RUNTIME_DIR").ok().map(PathBuf::from);

        // Wayland: bind the compositor socket and set WAYLAND_DISPLAY.
        if perms.display.wayland != PermissionState::Deny {
            if let Some(dir) = &runtime_dir {
                let socket = dir.join("wayland-0");
                if socket.exists() {
                    out.binds
                        .push((socket, "/run/wayland-0".to_string(), false));
                    out.env
                        .push(("WAYLAND_DISPLAY".to_string(), "wayland-0".to_string()));
                    out.env
                        .push(("XDG_RUNTIME_DIR".to_string(), "/run".to_string()));
                } else {
                    out.warnings
                        .push("wayland socket not found".to_string());
                }
            } else {
                out.warnings
                    .push("XDG_RUNTIME_DIR is not set; wayland is unavailable".to_string());
            }
        }

        // X11: bind the socket directory and set DISPLAY.
        if perms.display.x11 != PermissionState::Deny {
            let x11 = Path::new("/tmp/.X11-unix");
            if x11.exists() {
                out.binds
                    .push((x11.to_path_buf(), "/tmp/.X11-unix".to_string(), false));
                if let Ok(display) = std::env::var("DISPLAY") {
                    out.env.push(("DISPLAY".to_string(), display));
                }
            } else {
                out.warnings
                    .push("X11 socket directory not found".to_string());
            }
        }

        // Audio: PipeWire (and PulseAudio compatibility) sockets live in
        // XDG_RUNTIME_DIR. Playback and recording are separate permissions.
        let audio = perms.audio.clone().unwrap_or_default();
        let wants_audio = audio.playback != PermissionState::Deny
            || audio.recording != PermissionState::Deny;
        if wants_audio {
            if let Some(dir) = &runtime_dir {
                let pipewire = dir.join("pipewire-0");
                if pipewire.exists() {
                    out.binds
                        .push((pipewire, "/run/pipewire-0".to_string(), false));
                    out.env
                        .push(("PIPEWIRE_RUNTIME_DIR".to_string(), "/run".to_string()));
                } else {
                    out.warnings
                        .push("pipewire socket not found".to_string());
                }
                let pulse = dir.join("pulse").join("native");
                if pulse.exists() {
                    out.binds
                        .push((pulse, "/run/pulse/native".to_string(), false));
                }
            } else {
                out.warnings
                    .push("XDG_RUNTIME_DIR is not set; audio is unavailable".to_string());
            }
            if audio.recording == PermissionState::Deny {
                // Playback-only: the application still sees the socket, but
                // recording is not granted. The portal/pipewire policy is the
                // enforcement point for the recording side.
                out.warnings
                    .push("audio recording is denied; playback only".to_string());
            }
        }

        // D-Bus: expose the session bus only when the application declares
        // D-Bus names. When `xdg-dbus-proxy` is available, the sandbox gets a
        // filtered proxy socket that only allows the declared names
        // (`--talk=<name>`). Without the proxy, the raw bus socket is bound and
        // a warning states that name-level filtering is unavailable.
        let dbus_names = perms
            .ipc
            .as_ref()
            .map(|ipc| ipc.dbus.clone())
            .unwrap_or_default();
        if !dbus_names.is_empty() {
            if let Ok(address) = std::env::var("DBUS_SESSION_BUS_ADDRESS") {
                if let Some(path) = dbus_socket_path(&address) {
                    if path.exists() {
                        if let Some(proxy_bin) = find_dbus_proxy() {
                            let socket_path = dbus_proxy_socket_path();
                            let mut allowed_names = dbus_names.clone();
                            // The bus driver itself is always needed for name
                            // resolution and match rules.
                            if !allowed_names.iter().any(|n| n == "org.freedesktop.DBus") {
                                allowed_names.push("org.freedesktop.DBus".to_string());
                            }
                            out.dbus_proxy = Some(DbusProxySpec {
                                address: address.clone(),
                                socket_path: socket_path.clone(),
                                sandbox_path: "/run/dbus/system_bus_socket".to_string(),
                                allowed_names,
                            });
                            out.binds.push((
                                socket_path,
                                "/run/dbus/system_bus_socket".to_string(),
                                false,
                            ));
                            out.env.push((
                                "DBUS_SESSION_BUS_ADDRESS".to_string(),
                                "unix:path=/run/dbus/system_bus_socket".to_string(),
                            ));
                            let _ = proxy_bin;
                        } else {
                            out.binds
                                .push((path, "/run/dbus/system_bus_socket".to_string(), false));
                            out.env.push((
                                "DBUS_SESSION_BUS_ADDRESS".to_string(),
                                "unix:path=/run/dbus/system_bus_socket".to_string(),
                            ));
                            out.warnings.push(
                                "xdg-dbus-proxy not found; D-Bus name-level filtering is unavailable and the session bus is exposed"
                                    .to_string(),
                            );
                        }
                    } else {
                        out.warnings
                            .push("D-Bus session socket not found".to_string());
                    }
                }
            } else {
                out.warnings
                    .push("DBUS_SESSION_BUS_ADDRESS is not set".to_string());
            }
        }

        // Portal: xdg-desktop-portal is reached over the session bus. When the
        // host has the portal service and the application declares D-Bus
        // access, expose the portal service name.
        if !dbus_names.is_empty() && portal_available() {
            out.env.push((
                "VEYRA_PORTAL".to_string(),
                "org.freedesktop.portal.Desktop".to_string(),
            ));
        }

        // Camera: /dev/video* devices.
        if perms.devices.camera != PermissionState::Deny {
            let mut found = false;
            if let Ok(entries) = std::fs::read_dir("/dev") {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().to_string();
                    if name.starts_with("video") {
                        let path = entry.path();
                        out.binds
                            .push((path, format!("/dev/{name}"), true));
                        found = true;
                    }
                }
            }
            if !found {
                out.warnings
                    .push("no camera devices (/dev/video*) found".to_string());
            }
        }

        // USB: /dev/bus/usb.
        if perms.devices.usb != PermissionState::Deny {
            let usb = Path::new("/dev/bus/usb");
            if usb.exists() {
                out.binds
                    .push((usb.to_path_buf(), "/dev/bus/usb".to_string(), true));
            } else {
                out.warnings
                    .push("USB device directory /dev/bus/usb not found".to_string());
            }
        }

        out
    }
}

/// Extract the filesystem path from a D-Bus address such as
/// `unix:path=/run/user/1000/bus`.
fn dbus_socket_path(address: &str) -> Option<PathBuf> {
    for part in address.split(';') {
        for kv in part.split(',') {
            if let Some(path) = kv.strip_prefix("unix:path=") {
                return Some(PathBuf::from(path));
            }
            if let Some(path) = kv.strip_prefix("path=") {
                return Some(PathBuf::from(path));
            }
        }
    }
    None
}

/// Locate `xdg-dbus-proxy` in PATH.
fn find_dbus_proxy() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("PATH") {
        for dir in path.split(':') {
            let candidate = Path::new(dir).join("xdg-dbus-proxy");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Host path of the proxy socket created for a sandboxed run.
fn dbus_proxy_socket_path() -> PathBuf {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join(format!("veyra-dbus-proxy-{}.sock", std::process::id()))
}

/// Returns true if xdg-desktop-portal appears to be installed.
fn portal_available() -> bool {
    Path::new("/usr/share/dbus-1/services")
        .read_dir()
        .map(|mut dir| {
            dir.any(|entry| {
                entry
                    .ok()
                    .map(|e| {
                        e.file_name()
                            .to_string_lossy()
                            .starts_with("org.freedesktop.portal")
                    })
                    .unwrap_or(false)
            })
        })
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use veyra_manifest::permissions::{
        AudioPermissions, DevicePermissions, DisplayPermissions, IpcPermissions, NetworkPermissions,
        Permissions,
    };

    fn base_perms() -> Permissions {
        Permissions {
            schema: None,
            network: NetworkPermissions::default(),
            filesystem: Vec::new(),
            display: DisplayPermissions::default(),
            audio: None,
            devices: DevicePermissions::default(),
            ipc: None,
            process: None,
        }
    }

    #[test]
    fn no_permissions_yields_no_binds() {
        let integration = HostIntegration::resolve(&base_perms());
        assert!(integration.binds.is_empty());
        assert!(integration.env.is_empty());
    }

    #[test]
    fn dbus_socket_path_parsing() {
        assert_eq!(
            dbus_socket_path("unix:path=/run/user/1000/bus"),
            Some(PathBuf::from("/run/user/1000/bus"))
        );
        assert_eq!(
            dbus_socket_path("unix:path=/run/user/1000/bus,guid=abc"),
            Some(PathBuf::from("/run/user/1000/bus"))
        );
        assert_eq!(dbus_socket_path("tcp:host=localhost,port=1234"), None);
    }

    #[test]
    fn audio_permission_sets_pipewire_env_when_socket_exists() {
        let mut perms = base_perms();
        perms.audio = Some(AudioPermissions {
            playback: PermissionState::Allow,
            recording: PermissionState::Deny,
        });
        let integration = HostIntegration::resolve(&perms);
        // The test environment may not have a pipewire socket; just ensure
        // resolution does not panic and produces a warning or a bind.
        assert!(
            integration
                .binds
                .iter()
                .any(|(_, target, _)| target == "/run/pipewire-0")
                || integration
                    .warnings
                    .iter()
                    .any(|w| w.contains("pipewire") || w.contains("XDG_RUNTIME_DIR"))
        );
    }

    #[test]
    fn dbus_proxy_command_args_include_talk_rules() {
        let spec = DbusProxySpec {
            address: "unix:path=/run/user/1000/bus".to_string(),
            socket_path: PathBuf::from("/run/user/1000/veyra-dbus-proxy-1.sock"),
            sandbox_path: "/run/dbus/system_bus_socket".to_string(),
            allowed_names: vec![
                "org.freedesktop.portal.Desktop".to_string(),
                "org.freedesktop.DBus".to_string(),
            ],
        };
        let args = spec.command_args();
        assert_eq!(args[0], "unix:path=/run/user/1000/bus");
        assert_eq!(args[1], "/run/user/1000/veyra-dbus-proxy-1.sock");
        assert_eq!(args[2], "--filter");
        assert!(args.contains(&"--talk=org.freedesktop.portal.Desktop".to_string()));
        assert!(args.contains(&"--talk=org.freedesktop.DBus".to_string()));
        assert_eq!(args.len(), 5);
    }

    #[test]
    fn dbus_names_trigger_bus_binding() {
        let mut perms = base_perms();
        perms.ipc = Some(IpcPermissions {
            dbus: vec!["org.freedesktop.portal.Desktop".to_string()],
            unix_socket: Vec::new(),
        });
        let integration = HostIntegration::resolve(&perms);
        assert!(
            integration
                .binds
                .iter()
                .any(|(_, target, _)| target == "/run/dbus/system_bus_socket")
                || integration
                    .warnings
                    .iter()
                    .any(|w| w.contains("D-Bus") || w.contains("DBUS_SESSION_BUS_ADDRESS"))
        );
    }
}
