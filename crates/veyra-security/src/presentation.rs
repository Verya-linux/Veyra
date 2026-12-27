//! Human-readable permission presentation (`permissions.md` Section 6).

use serde::{Deserialize, Serialize};

use veyra_manifest::permissions::{
    Access, FilesystemGrant, PermissionState, Permissions,
};

/// A single human-readable permission line.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PermissionLine {
    /// Technical identifier, for example `network.internet`.
    pub id: String,
    /// Human-readable description.
    pub description: String,
    /// Current state: `Allowed`, `Denied`, or `Ask`.
    pub state: String,
    /// Whether the permission is currently granted.
    pub granted: bool,
}

/// Describe a single permission identifier.
pub fn describe_permission(id: &str) -> String {
    match id {
        "network.internet" => "Connect to the internet".to_string(),
        "network.local_network" => "Access devices on your local network".to_string(),
        "display.wayland" => "Show windows on your desktop (Wayland)".to_string(),
        "display.x11" => "Show windows on your desktop (X11)".to_string(),
        "audio.playback" => "Play audio".to_string(),
        "audio.recording" => "Use the microphone".to_string(),
        "devices.camera" => "Use the camera".to_string(),
        "devices.usb" => "Access USB devices".to_string(),
        "devices.gpu" => "Use the GPU".to_string(),
        "process.limited_process" => "Interact with other processes".to_string(),
        "ipc.dbus" => "Communicate over D-Bus".to_string(),
        "ipc.unix_socket" => "Use Unix sockets".to_string(),
        other => other.to_string(),
    }
}

fn state_label(state: PermissionState) -> &'static str {
    match state {
        PermissionState::Allow => "Allowed",
        PermissionState::Deny => "Denied",
        PermissionState::Ask => "Ask",
    }
}

fn push_state(
    out: &mut Vec<PermissionLine>,
    id: &str,
    state: PermissionState,
    description: Option<String>,
) {
    out.push(PermissionLine {
        id: id.to_string(),
        description: description.unwrap_or_else(|| describe_permission(id)),
        state: state_label(state).to_string(),
        granted: state == PermissionState::Allow,
    });
}

/// Describe all permissions in a declaration.
pub fn describe_permissions(perms: &Permissions) -> Vec<PermissionLine> {
    let mut out = Vec::new();
    push_state(&mut out, "network.internet", perms.network.internet, None);
    push_state(
        &mut out,
        "network.local_network",
        perms.network.local_network,
        None,
    );
    push_state(&mut out, "display.wayland", perms.display.wayland, None);
    push_state(&mut out, "display.x11", perms.display.x11, None);

    if let Some(audio) = &perms.audio {
        push_state(&mut out, "audio.playback", audio.playback, None);
        push_state(&mut out, "audio.recording", audio.recording, None);
    }
    push_state(&mut out, "devices.camera", perms.devices.camera, None);
    push_state(&mut out, "devices.usb", perms.devices.usb, None);
    push_state(&mut out, "devices.gpu", perms.devices.gpu, None);

    if let Some(process) = &perms.process {
        push_state(
            &mut out,
            "process.limited_process",
            process.limited_process,
            None,
        );
    }

    for grant in &perms.filesystem {
        out.push(describe_grant(grant));
    }

    if let Some(ipc) = &perms.ipc {
        for name in &ipc.dbus {
            out.push(PermissionLine {
                id: format!("ipc.dbus:{name}"),
                description: format!("Communicate with D-Bus name {name}"),
                state: "Allowed".to_string(),
                granted: true,
            });
        }
        for name in &ipc.unix_socket {
            out.push(PermissionLine {
                id: format!("ipc.unix_socket:{name}"),
                description: format!("Use Unix socket {name}"),
                state: "Allowed".to_string(),
                granted: true,
            });
        }
    }

    out
}

fn describe_grant(grant: &FilesystemGrant) -> PermissionLine {
    let access: Vec<&str> = grant
        .access
        .iter()
        .map(|a| match a {
            Access::Read => "read",
            Access::Write => "write",
            Access::Execute => "execute",
        })
        .collect();
    let verb = match (grant.access.contains(&Access::Write), grant.access.contains(&Access::Read)) {
        (true, true) => "Read and write",
        (true, false) => "Write",
        (false, true) => "Read",
        (false, false) => "Access",
    };
    let target = describe_path(&grant.path);
    PermissionLine {
        id: format!("filesystem:{}", grant.path),
        description: format!("{verb} {target} ({})", access.join(", ")),
        state: state_label(grant.state).to_string(),
        granted: grant.state == PermissionState::Allow,
    }
}

fn describe_path(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("xdg:") {
        let token = rest.split('/').next().unwrap_or("");
        let name = match token {
            "documents" => "your Documents folder",
            "downloads" => "your Downloads folder",
            "pictures" => "your Pictures folder",
            "music" => "your Music folder",
            "videos" => "your Videos folder",
            _ => "a folder",
        };
        if rest.contains("**") || rest.contains('*') {
            return format!("files matching {path} in {name}");
        }
        return name.to_string();
    }
    if path.contains('*') || path.contains('?') {
        return format!("files matching {path}");
    }
    format!("{path}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use veyra_manifest::permissions::Permissions;

    fn perms() -> Permissions {
        Permissions {
            schema: None,
            network: Default::default(),
            filesystem: vec![FilesystemGrant {
                path: "xdg:documents".to_string(),
                access: vec![Access::Read, Access::Write],
                state: PermissionState::Allow,
            }],
            display: Default::default(),
            audio: None,
            devices: Default::default(),
            ipc: None,
            process: None,
        }
    }

    #[test]
    fn describes_network_and_filesystem() {
        let lines = describe_permissions(&perms());
        let internet = lines.iter().find(|l| l.id == "network.internet").unwrap();
        assert_eq!(internet.description, "Connect to the internet");
        assert_eq!(internet.state, "Denied");
        let docs = lines
            .iter()
            .find(|l| l.id == "filesystem:xdg:documents")
            .unwrap();
        assert!(docs.description.contains("Read and write"));
        assert!(docs.description.contains("Documents"));
        assert!(docs.granted);
    }
}
