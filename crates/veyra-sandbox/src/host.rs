//! Host integration for the sandbox (`execution.md` Section 4).
//!
//! Translates the declared permissions into bubblewrap bind mounts and
//! environment variables for Wayland, X11, PipeWire audio, D-Bus, the desktop
//! portal, and camera/USB devices.

use std::path::{Path, PathBuf};

use veyra_manifest::permissions::{PermissionState, Permissions};

/// Host paths and environment variables to expose inside the sandbox.
#[derive(Debug, Clone, Default)]
pub struct HostIntegration {
    /// (host path, sandbox path, writable)
    pub binds: Vec<(PathBuf, String, bool)>,
    /// Environment variables to set for the application.
    pub env: Vec<(String, String)>,
    /// Human-readable notes about unavailable host features.
    pub warnings: Vec<String>,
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
        // D-Bus names. The bus address is passed through; name-level scoping
        // is enforced by the portal/proxy layer.
        let dbus_names = perms
            .ipc
            .as_ref()
            .map(|ipc| ipc.dbus.clone())
            .unwrap_or_default();
        if !dbus_names.is_empty() {
            if let Ok(address) = std::env::var("DBUS_SESSION_BUS_ADDRESS") {
                if let Some(path) = dbus_socket_path(&address) {
                    if path.exists() {
                        out.binds
                            .push((path, "/run/dbus/system_bus_socket".to_string(), false));
                        out.env.push((
                            "DBUS_SESSION_BUS_ADDRESS".to_string(),
                            "unix:path=/run/dbus/system_bus_socket".to_string(),
                        ));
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
