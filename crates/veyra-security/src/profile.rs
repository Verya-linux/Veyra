//! Permission profiles (`permissions.md` Section 5).
//!
//! A profile declares an *overlay*: fields that are omitted are inherited from
//! parent profiles, while an explicit `deny` overrides an inherited value.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use veyra_manifest::permissions::{
    Access, AudioPermissions, DevicePermissions, DisplayPermissions, FilesystemGrant,
    NetworkPermissions, PermissionState, Permissions, ProcessPermissions,
};

/// A named permission profile.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermissionProfile {
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extends: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required: Vec<String>,
    #[serde(default)]
    pub permissions: ProfilePermissions,
}

/// An overlay of permission states. `None` means "inherit from parent".
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProfilePermissions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<NetworkOverlay>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub filesystem: Vec<FilesystemGrant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<DisplayOverlay>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio: Option<AudioOverlay>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub devices: Option<DeviceOverlay>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipc: Option<IpcOverlay>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessOverlay>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetworkOverlay {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internet: Option<PermissionState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_network: Option<PermissionState>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DisplayOverlay {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wayland: Option<PermissionState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x11: Option<PermissionState>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AudioOverlay {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub playback: Option<PermissionState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recording: Option<PermissionState>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeviceOverlay {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub camera: Option<PermissionState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usb: Option<PermissionState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu: Option<PermissionState>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IpcOverlay {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dbus: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unix_socket: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProcessOverlay {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limited_process: Option<PermissionState>,
}

/// Errors from profile resolution.
#[derive(Debug, thiserror::Error)]
pub enum ProfileError {
    #[error("unknown profile '{0}'")]
    Unknown(String),
    #[error("profile cycle detected involving '{0}'")]
    Cycle(String),
    #[error("profile '{profile}' removes required permission '{permission}'")]
    RequiredRemoved { profile: String, permission: String },
    #[error("profile '{profile}' extends a profile from another repository: '{parent}'")]
    CrossRepository { profile: String, parent: String },
    #[error("invalid profile: {0}")]
    Invalid(String),
}

/// Built-in profiles (`permissions.md` Section 5.1).
pub fn builtin_profiles() -> BTreeMap<String, PermissionProfile> {
    let mut out = BTreeMap::new();

    out.insert(
        "editor".to_string(),
        PermissionProfile {
            name: "editor".to_string(),
            extends: Vec::new(),
            required: Vec::new(),
            permissions: ProfilePermissions::default(),
        },
    );

    out.insert(
        "browser".to_string(),
        PermissionProfile {
            name: "browser".to_string(),
            extends: Vec::new(),
            required: Vec::new(),
            permissions: ProfilePermissions {
                network: Some(NetworkOverlay {
                    internet: Some(PermissionState::Ask),
                    local_network: Some(PermissionState::Deny),
                }),
                display: Some(DisplayOverlay {
                    wayland: Some(PermissionState::Ask),
                    x11: Some(PermissionState::Ask),
                }),
                ..Default::default()
            },
        },
    );

    out.insert(
        "media-player".to_string(),
        PermissionProfile {
            name: "media-player".to_string(),
            extends: Vec::new(),
            required: Vec::new(),
            permissions: ProfilePermissions {
                display: Some(DisplayOverlay {
                    wayland: Some(PermissionState::Ask),
                    x11: Some(PermissionState::Ask),
                }),
                audio: Some(AudioOverlay {
                    playback: Some(PermissionState::Ask),
                    recording: Some(PermissionState::Deny),
                }),
                ..Default::default()
            },
        },
    );

    out.insert(
        "developer-tool".to_string(),
        PermissionProfile {
            name: "developer-tool".to_string(),
            extends: Vec::new(),
            required: Vec::new(),
            permissions: ProfilePermissions {
                network: Some(NetworkOverlay {
                    internet: Some(PermissionState::Deny),
                    local_network: Some(PermissionState::Ask),
                }),
                display: Some(DisplayOverlay {
                    wayland: Some(PermissionState::Ask),
                    x11: Some(PermissionState::Ask),
                }),
                ..Default::default()
            },
        },
    );

    out
}

/// Resolve a profile by name, composing `extends` chains.
///
/// `repository` is the repository that provides the profile, if any. A
/// repository-provided profile may extend built-in profiles and profiles from
/// the same repository.
pub fn resolve_profile(
    name: &str,
    profiles: &BTreeMap<String, PermissionProfile>,
    repository: Option<&str>,
) -> Result<PermissionProfile, ProfileError> {
    let mut visiting = Vec::new();
    resolve_inner(name, profiles, repository, &mut visiting)
}

fn resolve_inner(
    name: &str,
    profiles: &BTreeMap<String, PermissionProfile>,
    repository: Option<&str>,
    visiting: &mut Vec<String>,
) -> Result<PermissionProfile, ProfileError> {
    if visiting.iter().any(|n| n == name) {
        return Err(ProfileError::Cycle(name.to_string()));
    }
    let profile = profiles
        .get(name)
        .ok_or_else(|| ProfileError::Unknown(name.to_string()))?;

    // Check repository scoping for repository-provided profiles.
    if let Some(repo) = repository {
        if name.contains('.') && !name.starts_with(&format!("{repo}.")) {
            return Err(ProfileError::CrossRepository {
                profile: name.to_string(),
                parent: name.to_string(),
            });
        }
    }

    visiting.push(name.to_string());
    let mut merged = ProfilePermissions::default();
    for parent_name in &profile.extends {
        let parent = resolve_inner(parent_name, profiles, repository, visiting)?;
        merged = overlay(&merged, &parent.permissions);
    }
    visiting.pop();

    let resolved = overlay(&merged, &profile.permissions);

    // Required permissions must not be denied by the extending profile.
    for required in &profile.required {
        if is_denied(&resolved, required) {
            return Err(ProfileError::RequiredRemoved {
                profile: name.to_string(),
                permission: required.clone(),
            });
        }
    }

    Ok(PermissionProfile {
        name: profile.name.clone(),
        extends: profile.extends.clone(),
        required: profile.required.clone(),
        permissions: resolved,
    })
}

/// Apply `child` over `parent`: `Some` values override, `None` inherits.
fn overlay(parent: &ProfilePermissions, child: &ProfilePermissions) -> ProfilePermissions {
    let mut out = parent.clone();

    if let Some(child_net) = &child.network {
        let mut net = out.network.clone().unwrap_or_default();
        if child_net.internet.is_some() {
            net.internet = child_net.internet;
        }
        if child_net.local_network.is_some() {
            net.local_network = child_net.local_network;
        }
        out.network = Some(net);
    }
    if let Some(child_display) = &child.display {
        let mut display = out.display.clone().unwrap_or_default();
        if child_display.wayland.is_some() {
            display.wayland = child_display.wayland;
        }
        if child_display.x11.is_some() {
            display.x11 = child_display.x11;
        }
        out.display = Some(display);
    }
    if let Some(child_audio) = &child.audio {
        let mut audio = out.audio.clone().unwrap_or_default();
        if child_audio.playback.is_some() {
            audio.playback = child_audio.playback;
        }
        if child_audio.recording.is_some() {
            audio.recording = child_audio.recording;
        }
        out.audio = Some(audio);
    }
    if let Some(child_devices) = &child.devices {
        let mut devices = out.devices.clone().unwrap_or_default();
        if child_devices.camera.is_some() {
            devices.camera = child_devices.camera;
        }
        if child_devices.usb.is_some() {
            devices.usb = child_devices.usb;
        }
        if child_devices.gpu.is_some() {
            devices.gpu = child_devices.gpu;
        }
        out.devices = Some(devices);
    }
    if let Some(child_ipc) = &child.ipc {
        let mut ipc = out.ipc.clone().unwrap_or_default();
        for name in &child_ipc.dbus {
            if !ipc.dbus.contains(name) {
                ipc.dbus.push(name.clone());
            }
        }
        for name in &child_ipc.unix_socket {
            if !ipc.unix_socket.contains(name) {
                ipc.unix_socket.push(name.clone());
            }
        }
        out.ipc = Some(ipc);
    }
    if let Some(child_process) = &child.process {
        let mut process = out.process.clone().unwrap_or_default();
        if child_process.limited_process.is_some() {
            process.limited_process = child_process.limited_process;
        }
        out.process = Some(process);
    }
    for grant in &child.filesystem {
        out.filesystem.retain(|g| g.path != grant.path);
        out.filesystem.push(grant.clone());
    }
    out
}

fn is_denied(perms: &ProfilePermissions, id: &str) -> bool {
    match id {
        "network.internet" => perms
            .network
            .as_ref()
            .and_then(|n| n.internet)
            .map(|s| s == PermissionState::Deny)
            .unwrap_or(false),
        "network.local_network" => perms
            .network
            .as_ref()
            .and_then(|n| n.local_network)
            .map(|s| s == PermissionState::Deny)
            .unwrap_or(false),
        "display.wayland" => perms
            .display
            .as_ref()
            .and_then(|d| d.wayland)
            .map(|s| s == PermissionState::Deny)
            .unwrap_or(false),
        "display.x11" => perms
            .display
            .as_ref()
            .and_then(|d| d.x11)
            .map(|s| s == PermissionState::Deny)
            .unwrap_or(false),
        "devices.camera" => perms
            .devices
            .as_ref()
            .and_then(|d| d.camera)
            .map(|s| s == PermissionState::Deny)
            .unwrap_or(false),
        "devices.usb" => perms
            .devices
            .as_ref()
            .and_then(|d| d.usb)
            .map(|s| s == PermissionState::Deny)
            .unwrap_or(false),
        "devices.gpu" => perms
            .devices
            .as_ref()
            .and_then(|d| d.gpu)
            .map(|s| s == PermissionState::Deny)
            .unwrap_or(false),
        "audio.playback" => perms
            .audio
            .as_ref()
            .and_then(|a| a.playback)
            .map(|s| s == PermissionState::Deny)
            .unwrap_or(false),
        "audio.recording" => perms
            .audio
            .as_ref()
            .and_then(|a| a.recording)
            .map(|s| s == PermissionState::Deny)
            .unwrap_or(false),
        "process.limited_process" => perms
            .process
            .as_ref()
            .and_then(|p| p.limited_process)
            .map(|s| s == PermissionState::Deny)
            .unwrap_or(false),
        _ => false,
    }
}

/// Apply a resolved profile to an application's declared permissions.
///
/// The profile can only narrow or confirm what the application declared; it
/// never grants a permission the application did not declare.
pub fn apply_profile(declared: &Permissions, profile: &PermissionProfile) -> Permissions {
    let mut out = declared.clone();
    let p = &profile.permissions;

    if let Some(net) = &p.network {
        if let Some(state) = net.internet {
            out.network.internet = narrow(declared.network.internet, state);
        }
        if let Some(state) = net.local_network {
            out.network.local_network = narrow(declared.network.local_network, state);
        }
    }
    if let Some(display) = &p.display {
        if let Some(state) = display.wayland {
            out.display.wayland = narrow(declared.display.wayland, state);
        }
        if let Some(state) = display.x11 {
            out.display.x11 = narrow(declared.display.x11, state);
        }
    }
    if let Some(audio) = &p.audio {
        let mut target = declared.audio.clone().unwrap_or_default();
        if let Some(state) = audio.playback {
            target.playback = narrow(declared.audio.as_ref().map(|a| a.playback).unwrap_or(PermissionState::Deny), state);
        }
        if let Some(state) = audio.recording {
            target.recording = narrow(declared.audio.as_ref().map(|a| a.recording).unwrap_or(PermissionState::Deny), state);
        }
        out.audio = Some(target);
    }
    if let Some(devices) = &p.devices {
        if let Some(state) = devices.camera {
            out.devices.camera = narrow(declared.devices.camera, state);
        }
        if let Some(state) = devices.usb {
            out.devices.usb = narrow(declared.devices.usb, state);
        }
        if let Some(state) = devices.gpu {
            out.devices.gpu = narrow(declared.devices.gpu, state);
        }
    }
    if let Some(process) = &p.process {
        if let Some(state) = process.limited_process {
            let mut target = declared.process.clone().unwrap_or_default();
            target.limited_process = narrow(
                declared
                    .process
                    .as_ref()
                    .map(|p| p.limited_process)
                    .unwrap_or(PermissionState::Deny),
                state,
            );
            out.process = Some(target);
        }
    }
    out
}

fn narrow(declared: PermissionState, profile: PermissionState) -> PermissionState {
    if declared == PermissionState::Deny {
        PermissionState::Deny
    } else if profile == PermissionState::Deny {
        declared
    } else {
        PermissionState::most_restrictive(declared, profile)
    }
}

#[allow(dead_code)]
fn _unused(_: Access, _: NetworkPermissions, _: DisplayPermissions, _: AudioPermissions, _: DevicePermissions, _: ProcessPermissions) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_declared() -> Permissions {
        Permissions {
            schema: None,
            network: Default::default(),
            filesystem: Vec::new(),
            display: Default::default(),
            audio: None,
            devices: Default::default(),
            ipc: None,
            process: None,
        }
    }

    #[test]
    fn builtin_profiles_exist() {
        let profiles = builtin_profiles();
        assert!(profiles.contains_key("editor"));
        assert!(profiles.contains_key("browser"));
        assert!(profiles.contains_key("media-player"));
        assert!(profiles.contains_key("developer-tool"));
    }

    #[test]
    fn extends_composes_permissions() {
        let mut profiles = builtin_profiles();
        profiles.insert(
            "example.editor-lite".to_string(),
            PermissionProfile {
                name: "example.editor-lite".to_string(),
                extends: vec!["editor".to_string()],
                required: Vec::new(),
                permissions: ProfilePermissions::default(),
            },
        );
        let resolved = resolve_profile("example.editor-lite", &profiles, Some("example")).unwrap();
        assert_eq!(
            resolved.permissions.network.as_ref().and_then(|n| n.internet),
            None
        );
    }

    #[test]
    fn cycle_is_rejected() {
        let mut profiles = builtin_profiles();
        profiles.insert(
            "a".to_string(),
            PermissionProfile {
                name: "a".to_string(),
                extends: vec!["b".to_string()],
                required: Vec::new(),
                permissions: ProfilePermissions::default(),
            },
        );
        profiles.insert(
            "b".to_string(),
            PermissionProfile {
                name: "b".to_string(),
                extends: vec!["a".to_string()],
                required: Vec::new(),
                permissions: ProfilePermissions::default(),
            },
        );
        assert!(matches!(
            resolve_profile("a", &profiles, None),
            Err(ProfileError::Cycle(_))
        ));
    }

    #[test]
    fn profile_never_widens_declared() {
        let profiles = builtin_profiles();
        let browser = resolve_profile("browser", &profiles, None).unwrap();
        let applied = apply_profile(&empty_declared(), &browser);
        assert_eq!(applied.network.internet, PermissionState::Deny);
    }

    #[test]
    fn explicit_deny_overrides_inherited_allow() {
        let mut profiles = builtin_profiles();
        profiles.insert(
            "example.strict".to_string(),
            PermissionProfile {
                name: "example.strict".to_string(),
                extends: vec!["browser".to_string()],
                required: Vec::new(),
                permissions: ProfilePermissions {
                    network: Some(NetworkOverlay {
                        internet: Some(PermissionState::Deny),
                        local_network: None,
                    }),
                    ..Default::default()
                },
            },
        );
        let resolved = resolve_profile("example.strict", &profiles, Some("example")).unwrap();
        assert_eq!(
            resolved.permissions.network.as_ref().and_then(|n| n.internet),
            Some(PermissionState::Deny)
        );
        // Omitted field is inherited from the parent.
        assert_eq!(
            resolved
                .permissions
                .network
                .as_ref()
                .and_then(|n| n.local_network),
            Some(PermissionState::Deny)
        );
    }
}
