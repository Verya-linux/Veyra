//! Permission declarations (`permissions.md`).

use serde::{Deserialize, Serialize};

use veyra_core::error::{Result, VeyraError};

/// The v0.1 permissions schema identifier.
pub const SCHEMA: &str = "org.veyra.permissions.v1";

/// Permission state (`permissions.md` Section 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PermissionState {
    Allow,
    Deny,
    Ask,
}

impl PermissionState {
    /// Restrictiveness rank: deny > ask > allow.
    pub fn rank(self) -> u8 {
        match self {
            PermissionState::Allow => 0,
            PermissionState::Ask => 1,
            PermissionState::Deny => 2,
        }
    }

    /// Return the more restrictive of two states.
    pub fn most_restrictive(a: Self, b: Self) -> Self {
        if a.rank() >= b.rank() {
            a
        } else {
            b
        }
    }
}

impl Default for PermissionState {
    fn default() -> Self {
        PermissionState::Deny
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkPermissions {
    #[serde(default)]
    pub internet: PermissionState,
    #[serde(default)]
    pub local_network: PermissionState,
}

impl Default for NetworkPermissions {
    fn default() -> Self {
        Self {
            internet: PermissionState::Deny,
            local_network: PermissionState::Deny,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisplayPermissions {
    #[serde(default)]
    pub wayland: PermissionState,
    #[serde(default)]
    pub x11: PermissionState,
}

impl Default for DisplayPermissions {
    fn default() -> Self {
        Self {
            wayland: PermissionState::Deny,
            x11: PermissionState::Deny,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AudioPermissions {
    #[serde(default)]
    pub playback: PermissionState,
    #[serde(default)]
    pub recording: PermissionState,
}

impl Default for AudioPermissions {
    fn default() -> Self {
        Self {
            playback: PermissionState::Deny,
            recording: PermissionState::Deny,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevicePermissions {
    #[serde(default)]
    pub camera: PermissionState,
    #[serde(default)]
    pub usb: PermissionState,
    #[serde(default)]
    pub gpu: PermissionState,
}

impl Default for DevicePermissions {
    fn default() -> Self {
        Self {
            camera: PermissionState::Deny,
            usb: PermissionState::Deny,
            gpu: PermissionState::Deny,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IpcPermissions {
    #[serde(default)]
    pub dbus: Vec<String>,
    #[serde(default)]
    pub unix_socket: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessPermissions {
    #[serde(default)]
    pub limited_process: PermissionState,
}

impl Default for ProcessPermissions {
    fn default() -> Self {
        Self {
            limited_process: PermissionState::Deny,
        }
    }
}

/// Filesystem access mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    Read,
    Write,
    Execute,
}

/// A filesystem path grant.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilesystemGrant {
    pub path: String,
    pub access: Vec<Access>,
    #[serde(default)]
    pub state: PermissionState,
}

/// The full permission declaration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Permissions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    pub network: NetworkPermissions,
    pub filesystem: Vec<FilesystemGrant>,
    pub display: DisplayPermissions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio: Option<AudioPermissions>,
    pub devices: DevicePermissions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipc: Option<IpcPermissions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessPermissions>,
}

impl Permissions {
    /// Validate the declaration against `permissions.md` Section 4.
    pub fn validate(&self) -> Result<()> {
        if let Some(schema) = &self.schema {
            if schema != SCHEMA {
                return Err(VeyraError::UnsupportedSchema(format!(
                    "expected {SCHEMA}, got {schema}"
                )));
            }
        }
        for (i, grant) in self.filesystem.iter().enumerate() {
            validate_grant(grant).map_err(|e| {
                VeyraError::Validation(format!("filesystem[{i}]: {e}"))
            })?;
        }
        Ok(())
    }

    /// Validate that `self` (an entrypoint permission set) only narrows `top`.
    pub fn validate_narrows(&self, top: &Permissions) -> std::result::Result<(), String> {
        check_narrow("network.internet", self.network.internet, top.network.internet)?;
        check_narrow(
            "network.local_network",
            self.network.local_network,
            top.network.local_network,
        )?;
        check_narrow("display.wayland", self.display.wayland, top.display.wayland)?;
        check_narrow("display.x11", self.display.x11, top.display.x11)?;
        check_narrow("devices.camera", self.devices.camera, top.devices.camera)?;
        check_narrow("devices.usb", self.devices.usb, top.devices.usb)?;
        check_narrow("devices.gpu", self.devices.gpu, top.devices.gpu)?;

        if let Some(audio) = &self.audio {
            let top_audio = top.audio.clone().unwrap_or_default();
            check_narrow("audio.playback", audio.playback, top_audio.playback)?;
            check_narrow("audio.recording", audio.recording, top_audio.recording)?;
        }
        if let Some(process) = &self.process {
            let top_process = top.process.clone().unwrap_or_default();
            check_narrow(
                "process.limited_process",
                process.limited_process,
                top_process.limited_process,
            )?;
        }
        if let Some(ipc) = &self.ipc {
            let top_ipc = top.ipc.clone().unwrap_or_default();
            for name in &ipc.dbus {
                if !top_ipc.dbus.contains(name) {
                    return Err(format!(
                        "ipc.dbus '{name}' is not declared by the top-level permissions"
                    ));
                }
            }
            for name in &ipc.unix_socket {
                if !top_ipc.unix_socket.contains(name) {
                    return Err(format!(
                        "ipc.unix_socket '{name}' is not declared by the top-level permissions"
                    ));
                }
            }
        }
        for grant in &self.filesystem {
            let allowed = top.filesystem.iter().any(|t| {
                t.path == grant.path
                    && grant.access.iter().all(|a| t.access.contains(a))
                    && grant.state.rank() >= t.state.rank()
            });
            if !allowed {
                return Err(format!(
                    "filesystem grant '{}' is not declared or is wider than the top-level permissions",
                    grant.path
                ));
            }
        }
        Ok(())
    }

    /// Compute the effective permission set: intersection with the more
    /// restrictive state winning (`manifest.md` Section 8.2).
    pub fn intersect(&self, other: &Permissions) -> Permissions {
        let mut out = self.clone();
        out.network.internet =
            PermissionState::most_restrictive(self.network.internet, other.network.internet);
        out.network.local_network = PermissionState::most_restrictive(
            self.network.local_network,
            other.network.local_network,
        );
        out.display.wayland =
            PermissionState::most_restrictive(self.display.wayland, other.display.wayland);
        out.display.x11 = PermissionState::most_restrictive(self.display.x11, other.display.x11);
        out.devices.camera =
            PermissionState::most_restrictive(self.devices.camera, other.devices.camera);
        out.devices.usb = PermissionState::most_restrictive(self.devices.usb, other.devices.usb);
        out.devices.gpu = PermissionState::most_restrictive(self.devices.gpu, other.devices.gpu);
        out.filesystem = self
            .filesystem
            .iter()
            .filter(|g| {
                other.filesystem.iter().any(|o| {
                    o.path == g.path && g.access.iter().all(|a| o.access.contains(a))
                })
            })
            .cloned()
            .collect();
        out
    }

    /// Set a single permission state by its identifier, for example
    /// `network.internet` or `devices.gpu`.
    ///
    /// Returns an error for unknown identifiers.
    pub fn set_state(&mut self, permission: &str, state: PermissionState) -> Result<()> {
        match permission {
            "network.internet" => self.network.internet = state,
            "network.local_network" => self.network.local_network = state,
            "display.wayland" => self.display.wayland = state,
            "display.x11" => self.display.x11 = state,
            "devices.camera" => self.devices.camera = state,
            "devices.usb" => self.devices.usb = state,
            "devices.gpu" => self.devices.gpu = state,
            "audio.playback" => {
                self.audio.get_or_insert_with(Default::default).playback = state;
            }
            "audio.recording" => {
                self.audio.get_or_insert_with(Default::default).recording = state;
            }
            "process.limited_process" => {
                self.process
                    .get_or_insert_with(Default::default)
                    .limited_process = state;
            }
            other => {
                return Err(VeyraError::Validation(format!(
                    "unknown permission '{other}'"
                )))
            }
        }
        Ok(())
    }

    /// Return the current state of a single permission identifier.
    pub fn state(&self, permission: &str) -> Option<PermissionState> {
        match permission {
            "network.internet" => Some(self.network.internet),
            "network.local_network" => Some(self.network.local_network),
            "display.wayland" => Some(self.display.wayland),
            "display.x11" => Some(self.display.x11),
            "devices.camera" => Some(self.devices.camera),
            "devices.usb" => Some(self.devices.usb),
            "devices.gpu" => Some(self.devices.gpu),
            "audio.playback" => Some(
                self.audio
                    .as_ref()
                    .map(|a| a.playback)
                    .unwrap_or(PermissionState::Deny),
            ),
            "audio.recording" => Some(
                self.audio
                    .as_ref()
                    .map(|a| a.recording)
                    .unwrap_or(PermissionState::Deny),
            ),
            "process.limited_process" => Some(
                self.process
                    .as_ref()
                    .map(|p| p.limited_process)
                    .unwrap_or(PermissionState::Deny),
            ),
            _ => None,
        }
    }
}

fn check_narrow(
    name: &str,
    child: PermissionState,
    top: PermissionState,
) -> std::result::Result<(), String> {
    if top == PermissionState::Deny && child != PermissionState::Deny {
        return Err(format!(
            "{name} widens a top-level deny to {child:?}"
        ));
    }
    if child.rank() < top.rank() {
        return Err(format!(
            "{name} widens the top-level state ({top:?} -> {child:?})"
        ));
    }
    Ok(())
}

fn validate_grant(grant: &FilesystemGrant) -> std::result::Result<(), String> {
    if grant.access.is_empty() {
        return Err("access must contain at least one of read, write, execute".to_string());
    }
    let mut seen = std::collections::HashSet::new();
    for a in &grant.access {
        if !seen.insert(*a) {
            return Err("access contains duplicates".to_string());
        }
    }
    validate_path(&grant.path)
}

/// Validate a filesystem grant path (`permissions.md` Section 3.2).
pub fn validate_path(path: &str) -> std::result::Result<(), String> {
    if path.is_empty() {
        return Err("path must not be empty".to_string());
    }
    if path.contains('\0') {
        return Err("path must not contain NUL bytes".to_string());
    }
    if path.split('/').any(|c| c == "..") {
        return Err("path must not contain '..' segments".to_string());
    }
    if path == "~/**" || path == "/**" || path == "~" || path == "/" {
        return Err("path must not grant the entire home directory or root".to_string());
    }
    let is_xdg = path.starts_with("xdg:");
    let is_abs = path.starts_with('/');
    if !is_xdg && !is_abs {
        return Err("path must be an XDG token or an absolute path".to_string());
    }
    if is_xdg {
        let rest = &path[4..];
        let token = rest.split('/').next().unwrap_or("");
        const XDG_TOKENS: &[&str] = &[
            "documents",
            "downloads",
            "pictures",
            "music",
            "videos",
        ];
        if !XDG_TOKENS.contains(&token) {
            return Err(format!("unknown XDG token '{token}'"));
        }
    }
    validate_glob(path)
}

fn validate_glob(path: &str) -> std::result::Result<(), String> {
    let segments: Vec<&str> = path.split('/').collect();
    for (i, seg) in segments.iter().enumerate() {
        if seg.contains("**") && *seg != "**" {
            return Err("'**' must appear only as a complete path segment".to_string());
        }
        if *seg == "**" && i != segments.len() - 1 {
            return Err("'**' must be the final path segment".to_string());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_validation() {
        assert!(validate_path("xdg:documents").is_ok());
        assert!(validate_path("/home/user/project").is_ok());
        assert!(validate_path("xdg:documents/**").is_ok());
        assert!(validate_path("relative/path").is_err());
        assert!(validate_path("/home/user/../etc").is_err());
        assert!(validate_path("/**").is_err());
        assert!(validate_path("~/**").is_err());
        assert!(validate_path("xdg:unknown").is_err());
        assert!(validate_path("/a/**/b").is_err());
    }

    #[test]
    fn set_state_and_state_roundtrip() {
        let mut perms = Permissions {
            schema: None,
            network: Default::default(),
            filesystem: Vec::new(),
            display: Default::default(),
            audio: None,
            devices: Default::default(),
            ipc: None,
            process: None,
        };
        perms.set_state("network.internet", PermissionState::Allow).unwrap();
        assert_eq!(perms.state("network.internet"), Some(PermissionState::Allow));
        perms.set_state("audio.recording", PermissionState::Ask).unwrap();
        assert_eq!(perms.state("audio.recording"), Some(PermissionState::Ask));
        assert!(perms.set_state("unknown.permission", PermissionState::Allow).is_err());
        assert_eq!(perms.state("unknown.permission"), None);
    }

    #[test]
    fn state_ordering() {
        assert_eq!(
            PermissionState::most_restrictive(PermissionState::Allow, PermissionState::Ask),
            PermissionState::Ask
        );
        assert_eq!(
            PermissionState::most_restrictive(PermissionState::Ask, PermissionState::Deny),
            PermissionState::Deny
        );
    }
}
