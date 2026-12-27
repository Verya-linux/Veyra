//! Integration tests for Phase 6 (security manager, profiles, presentation).

use veyra_manifest::permissions::{Access, FilesystemGrant, PermissionState, Permissions};
use veyra_security::{
    builtin_profiles, describe_permissions, evaluate_package_trust, resolve_profile,
    PermissionProfile, ProfileError,
};
use veyra_security::profile::{NetworkOverlay, ProfilePermissions};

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
fn builtin_profiles_resolve() {
    let profiles = builtin_profiles();
    for name in ["editor", "browser", "media-player", "developer-tool"] {
        let resolved = resolve_profile(name, &profiles, None).unwrap();
        assert_eq!(resolved.name, name);
    }
}

#[test]
fn repository_profile_must_be_namespaced() {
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
    assert_eq!(resolved.name, "example.editor-lite");

    // A profile from another repository is rejected.
    let err = resolve_profile("example.editor-lite", &profiles, Some("other")).unwrap_err();
    assert!(matches!(err, ProfileError::CrossRepository { .. }));
}

#[test]
fn required_permission_cannot_be_removed() {
    let mut profiles = builtin_profiles();
    profiles.insert(
        "example.strict".to_string(),
        PermissionProfile {
            name: "example.strict".to_string(),
            extends: vec!["browser".to_string()],
            required: vec!["network.internet".to_string()],
            permissions: ProfilePermissions {
                network: Some(NetworkOverlay {
                    internet: Some(PermissionState::Deny),
                    local_network: None,
                }),
                ..Default::default()
            },
        },
    );
    // The profile denies internet, which it also marks as required.
    let err = resolve_profile("example.strict", &profiles, Some("example")).unwrap_err();
    assert!(matches!(err, ProfileError::RequiredRemoved { .. }));
}

#[test]
fn presentation_is_human_readable() {
    let lines = describe_permissions(&perms());
    let docs = lines
        .iter()
        .find(|l| l.id == "filesystem:xdg:documents")
        .unwrap();
    assert!(docs.description.contains("Read and write"));
    assert!(docs.description.contains("Documents"));
    assert_eq!(docs.state, "Allowed");
    assert!(docs.granted);
}

#[test]
fn trust_evaluation_reports_unsigned() {
    use std::collections::BTreeMap;
    use veyra_manifest::ApplicationManifest;
    use veyra_package::{make_layer_entry, Archive, Package, PackageDescriptor, PackageKind};

    let mut layer = Archive::default();
    layer.insert_file("bin/hello", b"#!/bin/sh\necho hi\n".to_vec(), 0o755);
    let mut layer_bytes = Vec::new();
    layer.write_zstd(&mut layer_bytes, 3).unwrap();
    let layer_entry = make_layer_entry("application", "layers/application.tar.zst", &layer_bytes);

    let manifest_json = r#"{
  "schema": "org.veyra.application.v1",
  "id": "org.example.HelloWorld",
  "name": "Hello World",
  "version": "1.0.0",
  "architecture": ["x86_64"],
  "runtime": { "id": "org.veyra.Platform", "version": "1.0", "mode": "shared" },
  "execution": { "default": "sandbox", "supported": ["sandbox"] },
  "entrypoint": { "command": "bin/hello" },
  "permissions": {
    "network": { "internet": "deny", "local_network": "deny" },
    "filesystem": [],
    "devices": { "camera": "deny", "usb": "deny", "gpu": "deny" },
    "display": { "wayland": "deny", "x11": "deny" }
  }
}"#;
    let manifest = ApplicationManifest::from_json(manifest_json.as_bytes()).unwrap();
    let descriptor = PackageDescriptor {
        schema: veyra_package::PACKAGE_SCHEMA.to_string(),
        kind: PackageKind::Portable,
        id: "org.example.HelloWorld".to_string(),
        version: "1.0.0".to_string(),
        architecture: vec!["x86_64".to_string()],
        created: None,
        build: None,
        validity: None,
        layers: vec![layer_entry],
        extra: Default::default(),
    };
    let mut files = BTreeMap::new();
    files.insert("layers/application.tar.zst".to_string(), layer_bytes);
    let package = Package::build(descriptor, manifest, files).unwrap();

    let report = evaluate_package_trust(&package, &[]).unwrap();
    assert_eq!(report.decision, veyra_security::TrustDecision::Unsigned);
}
