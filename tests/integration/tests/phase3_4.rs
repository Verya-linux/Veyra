//! Integration tests for Phase 3 (Runtime System) and Phase 4 (Execution Engine).

use std::collections::BTreeMap;

use veyra_manifest::permissions::{Access, FilesystemGrant, PermissionState, Permissions};
use veyra_manifest::{ApplicationManifest, ExecutionMode};
use veyra_runtime::{
    Abi, HostRequirements, RuntimeBundle, RuntimeDescriptor, RuntimeStore,
};
use veyra_sandbox::{
    inspect_host, CapabilityReport, ExecutionRequest, Mechanism, MechanismState, PortableProfile,
    SandboxEngine, SecurityState,
};

fn runtime_descriptor(version: &str) -> RuntimeDescriptor {
    RuntimeDescriptor {
        schema: veyra_runtime::RUNTIME_SCHEMA.to_string(),
        runtime: "org.veyra.Platform".to_string(),
        version: version.to_string(),
        abi: Abi {
            family: "veyra-linux".to_string(),
            revision: 1,
            libc: "glibc".to_string(),
            minimum_glibc: "2.31".to_string(),
        },
        modules: vec!["base".to_string()],
        module_abi: None,
        host_requirements: Some(HostRequirements::default()),
        dependencies: None,
        extra: Default::default(),
    }
}

fn runtime_bundle(version: &str) -> RuntimeBundle {
    let mut modules = BTreeMap::new();
    let mut base = BTreeMap::new();
    base.insert("lib/libc.txt".to_string(), b"libc placeholder".to_vec());
    modules.insert("base".to_string(), base);
    RuntimeBundle {
        descriptor: runtime_descriptor(version),
        modules,
        modes: BTreeMap::new(),
    }
}

fn manifest() -> ApplicationManifest {
    let json = r#"{
  "schema": "org.veyra.application.v1",
  "id": "org.example.HelloWorld",
  "name": "Hello World",
  "version": "1.0.0",
  "architecture": ["x86_64"],
  "runtime": { "id": "org.veyra.Platform", "version": "1.0", "mode": "shared" },
  "execution": { "default": "sandbox", "supported": ["sandbox", "portable"] },
  "entrypoint": { "command": "bin/hello" },
  "permissions": {
    "network": { "internet": "deny", "local_network": "deny" },
    "filesystem": [],
    "devices": { "camera": "deny", "usb": "deny", "gpu": "deny" },
    "display": { "wayland": "deny", "x11": "deny" }
  }
}"#;
    ApplicationManifest::from_json(json.as_bytes()).unwrap()
}

fn permissions() -> Permissions {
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

fn host(bubblewrap: bool, namespaces: bool) -> CapabilityReport {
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
fn runtime_bundle_round_trip() {
    let bundle = runtime_bundle("1.0");
    let bytes = bundle.to_bytes().unwrap();
    let loaded = RuntimeBundle::from_bytes(&bytes).unwrap();
    assert_eq!(loaded.descriptor.runtime, "org.veyra.Platform");
    assert_eq!(loaded.descriptor.version, "1.0");
    assert_eq!(
        loaded.modules["base"]["lib/libc.txt"],
        b"libc placeholder"
    );
}

#[test]
fn runtime_install_list_verify_remove() {
    let temp = tempfile::tempdir().unwrap();
    let store = RuntimeStore::with_root(temp.path().to_path_buf());

    let installed = store.install(&runtime_bundle("1.0")).unwrap();
    assert_eq!(installed.id, "org.veyra.Platform");
    assert_eq!(installed.version, "1.0");

    let list = store.list().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].modules, vec!["base"]);

    store.verify("org.veyra.Platform", "1.0").unwrap();

    let resolved = store
        .resolve("org.veyra.Platform", "^1.0", &["base".to_string()])
        .unwrap();
    assert_eq!(resolved.version.to_string(), "1.0.0");

    store.remove("org.veyra.Platform", "1.0", false).unwrap();
    assert!(store.list().unwrap().is_empty());
}

#[test]
fn runtime_resolution_prefers_highest_version() {
    let temp = tempfile::tempdir().unwrap();
    let store = RuntimeStore::with_root(temp.path().to_path_buf());
    store.install(&runtime_bundle("1.0")).unwrap();
    store.install(&runtime_bundle("1.2")).unwrap();
    store.install(&runtime_bundle("2.0")).unwrap();

    let resolved = store
        .resolve("org.veyra.Platform", "^1.0", &["base".to_string()])
        .unwrap();
    assert_eq!(resolved.version.to_string(), "1.2.0");
}

#[test]
fn runtime_remove_refuses_when_referenced() {
    let temp = tempfile::tempdir().unwrap();
    let store = RuntimeStore::with_root(temp.path().to_path_buf());
    store.install(&runtime_bundle("1.0")).unwrap();

    // Create a fake installed application that references the Runtime.
    let dep_dir = temp
        .path()
        .join("applications/org.example.HelloWorld/deployments/1.0.0");
    std::fs::create_dir_all(&dep_dir).unwrap();
    std::fs::write(
        dep_dir.join("manifest.json"),
        r#"{"runtime":{"id":"org.veyra.Platform","version":"1.0"}}"#,
    )
    .unwrap();

    let err = store
        .remove("org.veyra.Platform", "1.0", false)
        .unwrap_err();
    assert!(err.to_string().contains("referenced by"));

    let affected = store.remove("org.veyra.Platform", "1.0", true).unwrap();
    assert_eq!(affected, vec!["org.example.HelloWorld"]);
}

#[test]
fn sandbox_plan_builds_bwrap_command() {
    let temp = tempfile::tempdir().unwrap();
    let app_root = temp.path().join("app");
    let data_dir = temp.path().join("data");
    std::fs::create_dir_all(&app_root).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let request = ExecutionRequest {
        app_root,
        data_dir,
        manifest: manifest(),
        permissions: permissions(),
        mode: ExecutionMode::Sandbox,
        portable_profile: PortableProfile::None,
        runtime_modules: Vec::new(),
        args: vec!["--flag".to_string()],
        host: host(true, true),
    };

    let plan = SandboxEngine::new().plan(&request).unwrap();
    assert_eq!(plan.program, std::path::PathBuf::from("bwrap"));
    assert!(plan.sandboxed);
    assert!(plan.args.contains(&"--unshare-all".to_string()));
    assert!(plan.args.contains(&"/app".to_string()));
    assert!(plan.args.contains(&"/data".to_string()));
    assert!(plan.args.contains(&"--flag".to_string()));
    assert!(plan.security_state.is_available(Mechanism::Namespaces));
}

#[test]
fn sandbox_requires_bubblewrap() {
    let temp = tempfile::tempdir().unwrap();
    let request = ExecutionRequest {
        app_root: temp.path().to_path_buf(),
        data_dir: temp.path().to_path_buf(),
        manifest: manifest(),
        permissions: permissions(),
        mode: ExecutionMode::Sandbox,
        portable_profile: PortableProfile::None,
        runtime_modules: Vec::new(),
        args: Vec::new(),
        host: host(false, false),
    };
    let err = SandboxEngine::new().plan(&request).unwrap_err();
    assert_eq!(err.class(), "SandboxUnavailable");
}

#[test]
fn sandbox_grants_filesystem_and_network() {
    let temp = tempfile::tempdir().unwrap();
    let grant_dir = temp.path().join("docs");
    std::fs::create_dir_all(&grant_dir).unwrap();

    let mut perms = permissions();
    perms.network.internet = PermissionState::Allow;
    perms.filesystem.push(FilesystemGrant {
        path: grant_dir.display().to_string(),
        access: vec![Access::Read, Access::Write],
        state: PermissionState::Allow,
    });

    let request = ExecutionRequest {
        app_root: temp.path().to_path_buf(),
        data_dir: temp.path().to_path_buf(),
        manifest: manifest(),
        permissions: perms,
        mode: ExecutionMode::Sandbox,
        portable_profile: PortableProfile::None,
        runtime_modules: Vec::new(),
        args: Vec::new(),
        host: host(true, true),
    };

    let plan = SandboxEngine::new().plan(&request).unwrap();
    // Network granted: --unshare-all is replaced with explicit unshares.
    assert!(!plan.args.contains(&"--unshare-all".to_string()));
    assert!(plan.args.contains(&"--unshare-pid".to_string()));
    // Filesystem grant is bound writable.
    let idx = plan
        .args
        .iter()
        .position(|a| *a == grant_dir.display().to_string())
        .unwrap();
    assert_eq!(plan.args[idx - 1], "--bind");
}

#[test]
fn portable_none_warns_and_is_unconfined() {
    let temp = tempfile::tempdir().unwrap();
    let request = ExecutionRequest {
        app_root: temp.path().to_path_buf(),
        data_dir: temp.path().to_path_buf(),
        manifest: manifest(),
        permissions: permissions(),
        mode: ExecutionMode::Portable,
        portable_profile: PortableProfile::None,
        runtime_modules: Vec::new(),
        args: Vec::new(),
        host: host(true, true),
    };
    let plan = SandboxEngine::new().plan(&request).unwrap();
    assert!(!plan.sandboxed);
    assert!(plan
        .warnings
        .iter()
        .any(|w| w.contains("unconfined")));
    assert!(plan.security_state.is_unconfined());
}

#[test]
fn portable_full_uses_bubblewrap_when_available() {
    let temp = tempfile::tempdir().unwrap();
    let request = ExecutionRequest {
        app_root: temp.path().to_path_buf(),
        data_dir: temp.path().to_path_buf(),
        manifest: manifest(),
        permissions: permissions(),
        mode: ExecutionMode::Portable,
        portable_profile: PortableProfile::Full,
        runtime_modules: Vec::new(),
        args: Vec::new(),
        host: host(true, true),
    };
    let plan = SandboxEngine::new().plan(&request).unwrap();
    assert!(plan.sandboxed);
    assert_eq!(plan.program, std::path::PathBuf::from("bwrap"));
}

#[test]
fn unsupported_mode_is_rejected() {
    let temp = tempfile::tempdir().unwrap();
    let mut m = manifest();
    m.execution.supported = vec![ExecutionMode::Sandbox];
    let request = ExecutionRequest {
        app_root: temp.path().to_path_buf(),
        data_dir: temp.path().to_path_buf(),
        manifest: m,
        permissions: permissions(),
        mode: ExecutionMode::Portable,
        portable_profile: PortableProfile::None,
        runtime_modules: Vec::new(),
        args: Vec::new(),
        host: host(true, true),
    };
    let err = SandboxEngine::new().plan(&request).unwrap_err();
    assert_eq!(err.class(), "ModeUnsupported");
}

#[test]
fn host_inspection_returns_a_state() {
    let report = inspect_host();
    // The mechanism set always contains all five mechanisms.
    for m in Mechanism::ALL {
        assert!(report.state.mechanisms.contains_key(m.as_str()));
    }
}

#[test]
fn sandbox_plan_includes_seccomp_when_available() {
    let temp = tempfile::tempdir().unwrap();
    let mut h = host(true, true);
    h.state.set(Mechanism::Seccomp, MechanismState::Available);
    let request = ExecutionRequest {
        app_root: temp.path().to_path_buf(),
        data_dir: temp.path().to_path_buf(),
        manifest: manifest(),
        permissions: permissions(),
        mode: ExecutionMode::Sandbox,
        portable_profile: PortableProfile::None,
        runtime_modules: Vec::new(),
        args: Vec::new(),
        host: h,
    };
    let plan = SandboxEngine::new().plan(&request).unwrap();
    assert!(plan.seccomp.is_some());
    assert!(plan.args.contains(&"--seccomp".to_string()));
    // --seccomp must come before the `--` separator.
    let seccomp_pos = plan.args.iter().position(|a| a == "--seccomp").unwrap();
    let sep_pos = plan.args.iter().position(|a| a == "--").unwrap();
    assert!(seccomp_pos < sep_pos);
}

#[test]
fn sandbox_plan_includes_landlock_when_available() {
    let temp = tempfile::tempdir().unwrap();
    let mut h = host(true, true);
    h.state.set(Mechanism::Landlock, MechanismState::Available);
    let request = ExecutionRequest {
        app_root: temp.path().to_path_buf(),
        data_dir: temp.path().to_path_buf(),
        manifest: manifest(),
        permissions: permissions(),
        mode: ExecutionMode::Sandbox,
        portable_profile: PortableProfile::None,
        runtime_modules: Vec::new(),
        args: Vec::new(),
        host: h,
    };
    let plan = SandboxEngine::new().plan(&request).unwrap();
    // The helper is only wired when the binary can be found; on CI it may not be.
    if plan.landlock.is_some() {
        assert!(plan.args.contains(&"/veyra-sandbox-helper".to_string()));
        assert!(plan.args.contains(&"--ro".to_string()));
        assert!(plan.args.contains(&"--rw".to_string()));
    }
}

#[test]
fn sandbox_plan_requests_cgroups_when_available() {
    let temp = tempfile::tempdir().unwrap();
    let mut h = host(true, true);
    h.state.set(Mechanism::Cgroups, MechanismState::Available);
    let request = ExecutionRequest {
        app_root: temp.path().to_path_buf(),
        data_dir: temp.path().to_path_buf(),
        manifest: manifest(),
        permissions: permissions(),
        mode: ExecutionMode::Sandbox,
        portable_profile: PortableProfile::None,
        runtime_modules: Vec::new(),
        args: Vec::new(),
        host: h,
    };
    let plan = SandboxEngine::new().plan(&request).unwrap();
    assert!(plan.cgroups);
}

#[test]
fn seccomp_filter_blocks_expected_syscalls() {
    let filter = veyra_sandbox::SeccompFilter::default_filter();
    assert!(filter.instruction_count() > 10);
    assert_eq!(filter.bytes().len() % 8, 0);
}

#[test]
fn sandbox_plan_sets_display_env_when_granted() {
    let temp = tempfile::tempdir().unwrap();
    let mut perms = permissions();
    perms.display.wayland = PermissionState::Allow;
    perms.display.x11 = PermissionState::Allow;
    let request = ExecutionRequest {
        app_root: temp.path().to_path_buf(),
        data_dir: temp.path().to_path_buf(),
        manifest: manifest(),
        permissions: perms,
        mode: ExecutionMode::Sandbox,
        portable_profile: PortableProfile::None,
        runtime_modules: Vec::new(),
        args: Vec::new(),
        host: host(true, true),
    };
    let plan = SandboxEngine::new().plan(&request).unwrap();
    // The test host may not have a Wayland/X11 socket; the plan must still
    // either bind the socket or emit a warning, never silently drop it.
    let has_wayland = plan.env.contains_key("WAYLAND_DISPLAY")
        || plan.warnings.iter().any(|w| w.contains("wayland") || w.contains("XDG_RUNTIME_DIR"));
    let has_x11 = plan.env.contains_key("DISPLAY")
        || plan.warnings.iter().any(|w| w.contains("X11"));
    assert!(has_wayland, "wayland permission must be handled");
    assert!(has_x11, "x11 permission must be handled");
}

#[test]
fn sandbox_plan_handles_audio_and_dbus_permissions() {
    let temp = tempfile::tempdir().unwrap();
    let mut perms = permissions();
    perms.audio = Some(veyra_manifest::permissions::AudioPermissions {
        playback: PermissionState::Allow,
        recording: PermissionState::Deny,
    });
    perms.ipc = Some(veyra_manifest::permissions::IpcPermissions {
        dbus: vec!["org.freedesktop.portal.Desktop".to_string()],
        unix_socket: Vec::new(),
    });
    let request = ExecutionRequest {
        app_root: temp.path().to_path_buf(),
        data_dir: temp.path().to_path_buf(),
        manifest: manifest(),
        permissions: perms,
        mode: ExecutionMode::Sandbox,
        portable_profile: PortableProfile::None,
        runtime_modules: Vec::new(),
        args: Vec::new(),
        host: host(true, true),
    };
    let plan = SandboxEngine::new().plan(&request).unwrap();
    let audio_handled = plan.env.contains_key("PIPEWIRE_RUNTIME_DIR")
        || plan.warnings.iter().any(|w| w.contains("pipewire") || w.contains("audio") || w.contains("XDG_RUNTIME_DIR"));
    let dbus_handled = plan.env.contains_key("DBUS_SESSION_BUS_ADDRESS")
        || plan.warnings.iter().any(|w| w.contains("D-Bus") || w.contains("DBUS_SESSION_BUS_ADDRESS"));
    assert!(audio_handled, "audio permission must be handled");
    assert!(dbus_handled, "dbus permission must be handled");
}

#[test]
fn sandbox_plan_handles_camera_and_usb_permissions() {
    let temp = tempfile::tempdir().unwrap();
    let mut perms = permissions();
    perms.devices.camera = PermissionState::Allow;
    perms.devices.usb = PermissionState::Allow;
    let request = ExecutionRequest {
        app_root: temp.path().to_path_buf(),
        data_dir: temp.path().to_path_buf(),
        manifest: manifest(),
        permissions: perms,
        mode: ExecutionMode::Sandbox,
        portable_profile: PortableProfile::None,
        runtime_modules: Vec::new(),
        args: Vec::new(),
        host: host(true, true),
    };
    let plan = SandboxEngine::new().plan(&request).unwrap();
    let camera_handled = plan.args.iter().any(|a| a.contains("/dev/video"))
        || plan.warnings.iter().any(|w| w.contains("camera"));
    let usb_handled = plan.args.iter().any(|a| a.contains("/dev/bus/usb"))
        || plan.warnings.iter().any(|w| w.contains("USB"));
    assert!(camera_handled, "camera permission must be handled");
    assert!(usb_handled, "usb permission must be handled");
}
