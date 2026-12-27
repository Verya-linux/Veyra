//! End-to-end tests for the Phase 2 MVP flow:
//! build -> sign -> verify -> install -> list -> run -> verify -> remove.

use std::collections::BTreeMap;

use ed25519_dalek::SigningKey;
use rand_core::OsRng;

use veyra_manifest::ApplicationManifest;
use veyra_package::{
    make_layer_entry, Archive, Package, PackageDescriptor, PackageKind, SignatureStatus,
};
use veyra_storage::InstalledApp;

fn hello_manifest(kind: PackageKind) -> ApplicationManifest {
    let kind_str = match kind {
        PackageKind::Portable => "portable",
        PackageKind::Installable => "installable",
    };
    let json = format!(
        r#"{{
  "schema": "org.veyra.application.v1",
  "id": "org.example.HelloWorld",
  "name": "Hello World",
  "version": "1.0.0",
  "architecture": ["x86_64"],
  "runtime": {{ "id": "org.veyra.Platform", "version": "1.0", "mode": "shared" }},
  "execution": {{ "default": "sandbox", "supported": ["sandbox", "portable"] }},
  "entrypoint": {{ "command": "bin/hello" }},
  "permissions": {{
    "network": {{ "internet": "deny", "local_network": "deny" }},
    "filesystem": [],
    "devices": {{ "camera": "deny", "usb": "deny", "gpu": "deny" }},
    "display": {{ "wayland": "deny", "x11": "deny" }}
  }},
  "metadata": {{ "license": "Apache-2.0", "kind_hint": "{kind_str}" }}
}}"#
    );
    ApplicationManifest::from_json(json.as_bytes()).unwrap()
}

fn build_hello(kind: PackageKind) -> Package {
    let mut layer = Archive::default();
    layer.insert_file(
        "bin/hello",
        b"#!/bin/sh\necho hello from veyra\n".to_vec(),
        0o755,
    );
    layer.insert_file("share/hello/data.txt", b"hello data".to_vec(), 0o644);
    let mut layer_bytes = Vec::new();
    layer.write_zstd(&mut layer_bytes, 3).unwrap();

    let layer_entry = make_layer_entry("application", "layers/application.tar.zst", &layer_bytes);

    let descriptor = PackageDescriptor {
        schema: veyra_package::PACKAGE_SCHEMA.to_string(),
        kind,
        id: "org.example.HelloWorld".to_string(),
        version: "1.0.0".to_string(),
        architecture: vec!["x86_64".to_string()],
        created: Some("2026-12-27T00:00:00Z".to_string()),
        build: None,
        validity: None,
        layers: vec![layer_entry],
        extra: Default::default(),
    };

    let mut files = BTreeMap::new();
    files.insert("layers/application.tar.zst".to_string(), layer_bytes);
    files.insert(
        "metadata/permissions.json".to_string(),
        br#"{
  "schema": "org.veyra.permissions.v1",
  "network": { "internet": "deny", "local_network": "deny" },
  "filesystem": [],
  "display": { "wayland": "deny", "x11": "deny" },
  "devices": { "camera": "deny", "usb": "deny", "gpu": "deny" }
}"#
        .to_vec(),
    );

    Package::build(descriptor, hello_manifest(kind), files).unwrap()
}

#[test]
fn package_round_trip_and_verify() {
    let package = build_hello(PackageKind::Portable);
    let bytes = package.to_bytes().unwrap();
    let loaded = Package::from_bytes(&bytes, Some("vapp")).unwrap();
    assert_eq!(loaded.descriptor.id, "org.example.HelloWorld");
    assert_eq!(loaded.manifest.name, "Hello World");
    let content = loaded.extract_layers().unwrap();
    assert_eq!(
        content.files.get("bin/hello").unwrap(),
        b"#!/bin/sh\necho hello from veyra\n"
    );
}

#[test]
fn kind_must_match_extension() {
    let package = build_hello(PackageKind::Portable);
    let bytes = package.to_bytes().unwrap();
    let err = Package::from_bytes(&bytes, Some("vapply")).unwrap_err();
    assert_eq!(err.class(), "KindMismatch");
}

#[test]
fn tampered_package_is_rejected() {
    let package = build_hello(PackageKind::Portable);
    let mut bytes = package.to_bytes().unwrap();
    // Flip a byte in the compressed stream.
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    let result = Package::from_bytes(&bytes, Some("vapp"));
    assert!(result.is_err());
}

#[test]
fn sign_and_verify() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key = signing_key.verifying_key();
    let key_id = veyra_package::key_id_for(&verifying_key);

    let package = build_hello(PackageKind::Installable);
    let signed = package.sign(&signing_key, &key_id, None).unwrap();
    let bytes = signed.to_bytes().unwrap();
    let loaded = Package::from_bytes(&bytes, Some("vapply")).unwrap();

    let status = loaded.verify_signatures(&[verifying_key]).unwrap();
    assert_eq!(
        status,
        SignatureStatus::Verified {
            key_id: key_id.clone()
        }
    );

    let wrong_key = SigningKey::generate(&mut OsRng).verifying_key();
    let status = loaded.verify_signatures(&[wrong_key]).unwrap();
    assert_eq!(status, SignatureStatus::Untrusted);
}

#[test]
fn convert_preserves_payload() {
    let package = build_hello(PackageKind::Portable);
    let converted = package.convert(PackageKind::Installable).unwrap();
    assert_eq!(converted.descriptor.kind, PackageKind::Installable);
    assert!(converted.signatures.is_empty());
    assert_eq!(
        converted.files.get("layers/application.tar.zst"),
        package.files.get("layers/application.tar.zst")
    );
    let bytes = converted.to_bytes().unwrap();
    let loaded = Package::from_bytes(&bytes, Some("vapply")).unwrap();
    assert_eq!(loaded.descriptor.kind, PackageKind::Installable);
}

#[test]
fn install_list_verify_remove() {
    let temp = tempfile::tempdir().unwrap();

    let signing_key = SigningKey::generate(&mut OsRng);
    let key_id = veyra_package::key_id_for(&signing_key.verifying_key());
    let package = build_hello(PackageKind::Installable);
    let signed = package.sign(&signing_key, &key_id, None).unwrap();
    let bytes = signed.to_bytes().unwrap();
    let loaded = Package::from_bytes(&bytes, Some("vapply")).unwrap();

    let app = InstalledApp::with_root(temp.path().to_path_buf());
    let deployment = app.install(&loaded, "deadbeef").unwrap();
    assert_eq!(deployment.manifest.id, "org.example.HelloWorld");

    let list = app.list().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].id, "org.example.HelloWorld");
    assert_eq!(list[0].version, "1.0.0");

    let current = app.current_deployment("org.example.HelloWorld").unwrap();
    current.verify(&app.store).unwrap();
    assert!(current.root().join("bin/hello").is_file());

    // Content store deduplicates identical file content.
    let objects = app.store.list().unwrap();
    assert!(!objects.is_empty());

    app.remove("org.example.HelloWorld").unwrap();
    assert!(app.list().unwrap().is_empty());
}

#[test]
fn rollback_switches_to_previous_version() {
    let temp = tempfile::tempdir().unwrap();

    let app = InstalledApp::with_root(temp.path().to_path_buf());

    // Install 1.0.0
    let p1 = build_hello(PackageKind::Installable);
    app.install(&p1, "hash1").unwrap();

    // Build 1.1.0
    let mut p2 = build_hello(PackageKind::Installable);
    p2.descriptor.version = "1.1.0".to_string();
    p2.manifest.version = "1.1.0".to_string();
    let p2 = Package::build(
        p2.descriptor.clone(),
        p2.manifest.clone(),
        p2.files.clone(),
    )
    .unwrap();
    app.install(&p2, "hash2").unwrap();
    assert_eq!(
        app.current_version("org.example.HelloWorld").unwrap(),
        Some("1.1.0".to_string())
    );

    let rolled = app.rollback("org.example.HelloWorld").unwrap();
    assert_eq!(rolled, "1.0.0");
    assert_eq!(
        app.current_version("org.example.HelloWorld").unwrap(),
        Some("1.0.0".to_string())
    );
}

#[test]
fn gc_removes_unreferenced_objects() {
    let temp = tempfile::tempdir().unwrap();

    let app = InstalledApp::with_root(temp.path().to_path_buf());
    let p = build_hello(PackageKind::Installable);
    app.install(&p, "hash").unwrap();

    // Add an unreferenced object.
    app.store.put(b"orphan data").unwrap();
    let before = app.store.list().unwrap().len();
    let removed = app.gc().unwrap();
    assert_eq!(removed, 1);
    let after = app.store.list().unwrap().len();
    assert_eq!(before - 1, after);
}
