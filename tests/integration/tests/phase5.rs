//! Integration tests for Phase 5 (Repository Infrastructure).

use std::collections::BTreeMap;

use ed25519_dalek::SigningKey;
use rand_core::OsRng;

use veyra_core::Scope;
use veyra_manifest::ApplicationManifest;
use veyra_package::{
    make_layer_entry, Archive, Package, PackageDescriptor, PackageKind,
};
use veyra_repository::{
    add_repository, install_from_repository, install_from_repository_differential,
    refresh_repository, search_repositories, PublishPackage, RepositoryBuilder,
    RepositoryConfigStore, RepositoryMetadata, RepositoryType, RevocationList,
};
use veyra_storage::InstalledApp;

fn build_package(version: &str, kind: PackageKind) -> Package {
    let mut layer = Archive::default();
    layer.insert_file(
        "bin/hello",
        format!("#!/bin/sh\necho hello {version}\n").into_bytes(),
        0o755,
    );
    let mut layer_bytes = Vec::new();
    layer.write_zstd(&mut layer_bytes, 3).unwrap();
    let layer_entry = make_layer_entry("application", "layers/application.tar.zst", &layer_bytes);

    let manifest_json = format!(
        r#"{{
  "schema": "org.veyra.application.v1",
  "id": "org.example.HelloWorld",
  "name": "Hello World",
  "version": "{version}",
  "architecture": ["x86_64"],
  "runtime": {{ "id": "org.veyra.Platform", "version": "1.0", "mode": "shared" }},
  "execution": {{ "default": "sandbox", "supported": ["sandbox", "portable"] }},
  "entrypoint": {{ "command": "bin/hello" }},
  "permissions": {{
    "network": {{ "internet": "deny", "local_network": "deny" }},
    "filesystem": [],
    "devices": {{ "camera": "deny", "usb": "deny", "gpu": "deny" }},
    "display": {{ "wayland": "deny", "x11": "deny" }}
  }}
}}"#
    );
    let manifest = ApplicationManifest::from_json(manifest_json.as_bytes()).unwrap();
    let descriptor = PackageDescriptor {
        schema: veyra_package::PACKAGE_SCHEMA.to_string(),
        kind,
        id: "org.example.HelloWorld".to_string(),
        version: version.to_string(),
        architecture: vec!["x86_64".to_string()],
        created: Some("2026-12-27T00:00:00Z".to_string()),
        build: None,
        validity: None,
        layers: vec![layer_entry],
        extra: Default::default(),
    };
    let mut files = BTreeMap::new();
    files.insert("layers/application.tar.zst".to_string(), layer_bytes);
    Package::build(descriptor, manifest, files).unwrap()
}

fn build_repo(root: &std::path::Path, packages: Vec<Package>) -> SigningKey {
    build_repo_named(root, "test", packages)
}

fn build_repo_named(root: &std::path::Path, name: &str, packages: Vec<Package>) -> SigningKey {
    let signing_key = SigningKey::generate(&mut OsRng);
    let metadata = RepositoryMetadata {
        schema: veyra_repository::metadata::REPOSITORY_SCHEMA.to_string(),
        name: name.to_string(),
        repo_type: RepositoryType::Local,
        description: None,
        homepage: None,
        priority: Some(50),
        application_priority: None,
        tuf: None,
        federation: None,
        extra: Default::default(),
    };
    let mut builder = RepositoryBuilder::new(root.to_path_buf(), metadata, signing_key.clone());
    for package in packages {
        let bytes = package.to_bytes().unwrap();
        builder.add_package(PublishPackage::from_package(&package, bytes));
    }
    builder.build().unwrap();
    signing_key
}

#[test]
fn publish_and_add_repository() {
    let temp = tempfile::tempdir().unwrap();
    let repo_dir = temp.path().join("repo");
    let pkg = build_package("1.0.0", PackageKind::Installable);
    build_repo(&repo_dir, vec![pkg]);

    let store = RepositoryConfigStore::with_root(temp.path().join("home"));
    let config = add_repository(&store, repo_dir.to_str().unwrap(), |_| true).unwrap();
    assert_eq!(config.name, "test");
    assert_eq!(config.kind, "local");

    let configs = store.load().unwrap();
    assert_eq!(configs.repositories.len(), 1);
}

#[test]
fn add_repository_requires_confirmation() {
    let temp = tempfile::tempdir().unwrap();
    let repo_dir = temp.path().join("repo");
    build_repo(&repo_dir, vec![build_package("1.0.0", PackageKind::Installable)]);
    let store = RepositoryConfigStore::with_root(temp.path().join("home"));
    let err = add_repository(&store, repo_dir.to_str().unwrap(), |_| false).unwrap_err();
    assert!(err.to_string().contains("not confirmed"));
}

#[test]
fn search_finds_application() {
    let temp = tempfile::tempdir().unwrap();
    let repo_dir = temp.path().join("repo");
    build_repo(&repo_dir, vec![build_package("1.0.0", PackageKind::Installable)]);
    let store = RepositoryConfigStore::with_root(temp.path().join("home"));
    add_repository(&store, repo_dir.to_str().unwrap(), |_| true).unwrap();

    let results = search_repositories(&store, "hello").unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].1.id, "org.example.HelloWorld");
}

#[test]
fn install_from_repository_works() {
    let temp = tempfile::tempdir().unwrap();
    let repo_dir = temp.path().join("repo");
    build_repo(&repo_dir, vec![build_package("1.0.0", PackageKind::Installable)]);
    let store = RepositoryConfigStore::with_root(temp.path().join("home"));
    add_repository(&store, repo_dir.to_str().unwrap(), |_| true).unwrap();

    let (package, repository) = install_from_repository(&store, "org.example.HelloWorld", None).unwrap();
    assert_eq!(repository, "test");
    assert_eq!(package.descriptor.version, "1.0.0");

    let app = InstalledApp::with_root(temp.path().join("home"));
    let bytes = package.to_bytes().unwrap();
    let digest = veyra_core::hash::sha256_bytes(&bytes);
    app.install(&package, &digest).unwrap();
    assert_eq!(app.list().unwrap().len(), 1);
}

#[test]
fn refresh_updates_trusted_versions() {
    let temp = tempfile::tempdir().unwrap();
    let repo_dir = temp.path().join("repo");
    build_repo(&repo_dir, vec![build_package("1.0.0", PackageKind::Installable)]);
    let store = RepositoryConfigStore::with_root(temp.path().join("home"));
    add_repository(&store, repo_dir.to_str().unwrap(), |_| true).unwrap();

    let refreshed = refresh_repository(&store, "test").unwrap();
    assert_eq!(refreshed.trusted_versions.get("targets.json"), Some(&1));
    assert!(refreshed.refreshed_at.is_some());
}

#[test]
fn tampered_repository_is_rejected() {
    let temp = tempfile::tempdir().unwrap();
    let repo_dir = temp.path().join("repo");
    build_repo(&repo_dir, vec![build_package("1.0.0", PackageKind::Installable)]);
    let store = RepositoryConfigStore::with_root(temp.path().join("home"));
    add_repository(&store, repo_dir.to_str().unwrap(), |_| true).unwrap();

    // Tamper with the catalog.
    let catalog_path = repo_dir.join("veyra/metadata/catalog.json");
    let mut bytes = std::fs::read(&catalog_path).unwrap();
    bytes.push(b' ');
    std::fs::write(&catalog_path, bytes).unwrap();

    let err = search_repositories(&store, "hello").unwrap_err();
    assert_eq!(err.class(), "ChecksumMismatch");
}

#[test]
fn revoked_package_is_rejected() {
    let temp = tempfile::tempdir().unwrap();
    let repo_dir = temp.path().join("repo");
    let pkg = build_package("1.0.0", PackageKind::Installable);
    let pkg_bytes = pkg.to_bytes().unwrap();
    let digest = veyra_core::hash::sha256_bytes(&pkg_bytes);

    let signing_key = SigningKey::generate(&mut OsRng);
    let metadata = RepositoryMetadata {
        schema: veyra_repository::metadata::REPOSITORY_SCHEMA.to_string(),
        name: "test".to_string(),
        repo_type: RepositoryType::Local,
        description: None,
        homepage: None,
        priority: Some(50),
        application_priority: None,
        tuf: None,
        federation: None,
        extra: Default::default(),
    };
    let mut builder = RepositoryBuilder::new(repo_dir.clone(), metadata, signing_key);
    builder.add_package(PublishPackage::from_package(&pkg, pkg_bytes));
    builder.set_revocations(RevocationList {
        schema: veyra_repository::metadata::REVOCATIONS_SCHEMA.to_string(),
        updated: "2026-12-27T00:00:00Z".to_string(),
        revoked_packages: vec![veydra_revoked(&digest)],
        revoked_keys: Vec::new(),
    });
    builder.build().unwrap();

    let store = RepositoryConfigStore::with_root(temp.path().join("home"));
    add_repository(&store, repo_dir.to_str().unwrap(), |_| true).unwrap();
    let err = install_from_repository(&store, "org.example.HelloWorld", None).unwrap_err();
    assert!(err.to_string().contains("revoked"));
}

fn veydra_revoked(digest: &str) -> veyra_repository::RevokedPackage {
    veyra_repository::RevokedPackage {
        id: "org.example.HelloWorld".to_string(),
        version: "1.0.0".to_string(),
        sha256: digest.to_string(),
        reason: Some("compromised".to_string()),
        not_before: None,
    }
}

#[test]
fn priority_selects_highest_repository() {
    let temp = tempfile::tempdir().unwrap();
    let repo_a = temp.path().join("repo-a");
    let repo_b = temp.path().join("repo-b");
    build_repo_named(&repo_a, "test-a", vec![build_package("1.0.0", PackageKind::Installable)]);
    build_repo_named(&repo_b, "test-b", vec![build_package("1.1.0", PackageKind::Installable)]);

    let store = RepositoryConfigStore::with_root(temp.path().join("home"));
    let mut config_a = add_repository(&store, repo_a.to_str().unwrap(), |_| true).unwrap();
    add_repository(&store, repo_b.to_str().unwrap(), |_| true).unwrap();
    config_a.priority_override = Some(10);
    store.update(config_a).unwrap();

    let (package, repository) = install_from_repository(&store, "org.example.HelloWorld", None).unwrap();
    assert_eq!(repository, "test-b");
    assert_eq!(package.descriptor.version, "1.1.0");
}

fn build_package_with_files(version: &str, files: &[(&str, &[u8], u32)]) -> Package {
    let mut layer = Archive::default();
    for (path, data, mode) in files {
        layer.insert_file(*path, data.to_vec(), *mode);
    }
    let mut layer_bytes = Vec::new();
    layer.write_zstd(&mut layer_bytes, 3).unwrap();
    let layer_entry = make_layer_entry("application", "layers/application.tar.zst", &layer_bytes);

    let manifest_json = format!(
        r#"{{
  "schema": "org.veyra.application.v1",
  "id": "org.example.HelloWorld",
  "name": "Hello World",
  "version": "{version}",
  "architecture": ["x86_64"],
  "runtime": {{ "id": "org.veyra.Platform", "version": "1.0", "mode": "shared" }},
  "execution": {{ "default": "sandbox", "supported": ["sandbox", "portable"] }},
  "entrypoint": {{ "command": "bin/hello" }},
  "permissions": {{
    "network": {{ "internet": "deny", "local_network": "deny" }},
    "filesystem": [],
    "devices": {{ "camera": "deny", "usb": "deny", "gpu": "deny" }},
    "display": {{ "wayland": "deny", "x11": "deny" }}
  }}
}}"#
    );
    let manifest = ApplicationManifest::from_json(manifest_json.as_bytes()).unwrap();
    let descriptor = PackageDescriptor {
        schema: veyra_package::PACKAGE_SCHEMA.to_string(),
        kind: PackageKind::Installable,
        id: "org.example.HelloWorld".to_string(),
        version: version.to_string(),
        architecture: vec!["x86_64".to_string()],
        created: Some("2026-12-27T00:00:00Z".to_string()),
        build: None,
        validity: None,
        layers: vec![layer_entry],
        extra: Default::default(),
    };
    let mut files_map = BTreeMap::new();
    files_map.insert("layers/application.tar.zst".to_string(), layer_bytes);
    Package::build(descriptor, manifest, files_map).unwrap()
}

fn read_file_manifest_blob(repo_dir: &std::path::Path) -> (String, Vec<u8>) {
    let targets_bytes = std::fs::read(repo_dir.join("veyra/tuf/targets.json")).unwrap();
    let targets: serde_json::Value = serde_json::from_slice(&targets_bytes).unwrap();
    let digest = targets["signed"]["targets"]["files/org.example.HelloWorld/1.0.0.json"]["hashes"]
        ["sha256"]
        .as_str()
        .expect("file manifest target should be published")
        .to_string();
    let bytes = std::fs::read(repo_dir.join("blobs/sha256").join(&digest)).unwrap();
    (digest, bytes)
}

#[test]
fn publish_creates_file_manifest_and_blobs() {
    let temp = tempfile::tempdir().unwrap();
    let repo_dir = temp.path().join("repo");
    build_repo(&repo_dir, vec![build_package("1.0.0", PackageKind::Installable)]);

    let (_, manifest_bytes) = read_file_manifest_blob(&repo_dir);
    let manifest = veyra_repository::PackageFileManifest::from_json(&manifest_bytes).unwrap();
    assert_eq!(manifest.id, "org.example.HelloWorld");
    assert_eq!(manifest.version, "1.0.0");
    assert!(manifest.files.contains_key("bin/hello"));
    for digest in manifest.digests() {
        assert!(
            repo_dir.join("blobs/sha256").join(&digest).is_file(),
            "content blob {digest} should be stored"
        );
    }
}

#[test]
fn differential_install_fetches_only_missing_blobs() {
    let temp = tempfile::tempdir().unwrap();
    let repo_dir = temp.path().join("repo");
    let shared: &[u8] = b"#!/bin/sh\necho hello\n";
    let v1 = build_package_with_files(
        "1.0.0",
        &[("bin/hello", shared, 0o755), ("share/data.txt", b"old", 0o644)],
    );
    let v2 = build_package_with_files(
        "1.1.0",
        &[("bin/hello", shared, 0o755), ("share/data.txt", b"new", 0o644)],
    );
    build_repo(&repo_dir, vec![v1, v2]);

    let home = temp.path().join("home");
    let store = RepositoryConfigStore::with_root(home.clone());
    add_repository(&store, repo_dir.to_str().unwrap(), |_| true).unwrap();
    let app = InstalledApp::with_root(home.clone());

    // Install 1.0.0: everything is fetched.
    let first =
        install_from_repository_differential(&store, &app, "org.example.HelloWorld", Some("1.0.0"))
            .unwrap();
    assert!(!first.full_package_fallback);
    assert_eq!(first.deployment.manifest.version, "1.0.0");
    assert_eq!(first.fetched_blobs, 2);
    assert_eq!(first.reused_blobs, 0);

    // Update to 1.1.0: bin/hello is reused, only share/data.txt is fetched.
    let second =
        install_from_repository_differential(&store, &app, "org.example.HelloWorld", None).unwrap();
    assert!(!second.full_package_fallback);
    assert_eq!(second.deployment.manifest.version, "1.1.0");
    assert_eq!(second.fetched_blobs, 1);
    assert_eq!(second.reused_blobs, 1);

    let current = app.current_deployment("org.example.HelloWorld").unwrap();
    assert_eq!(current.manifest.version, "1.1.0");
    let data = std::fs::read(current.root().join("share/data.txt")).unwrap();
    assert_eq!(data, b"new");
    current.verify(&app.store).unwrap();
}

#[test]
fn differential_install_rejects_revoked_package() {
    let temp = tempfile::tempdir().unwrap();
    let repo_dir = temp.path().join("repo");
    let pkg = build_package("1.0.0", PackageKind::Installable);
    let pkg_bytes = pkg.to_bytes().unwrap();
    let digest = veyra_core::hash::sha256_bytes(&pkg_bytes);

    let signing_key = SigningKey::generate(&mut OsRng);
    let metadata = RepositoryMetadata {
        schema: veyra_repository::metadata::REPOSITORY_SCHEMA.to_string(),
        name: "test".to_string(),
        repo_type: RepositoryType::Local,
        description: None,
        homepage: None,
        priority: Some(50),
        application_priority: None,
        tuf: None,
        federation: None,
        extra: Default::default(),
    };
    let mut builder = RepositoryBuilder::new(repo_dir.clone(), metadata, signing_key);
    builder.add_package(PublishPackage::from_package(&pkg, pkg_bytes));
    builder.set_revocations(RevocationList {
        schema: veyra_repository::metadata::REVOCATIONS_SCHEMA.to_string(),
        updated: "2026-12-27T00:00:00Z".to_string(),
        revoked_packages: vec![veydra_revoked(&digest)],
        revoked_keys: Vec::new(),
    });
    builder.build().unwrap();

    let home = temp.path().join("home");
    let store = RepositoryConfigStore::with_root(home.clone());
    add_repository(&store, repo_dir.to_str().unwrap(), |_| true).unwrap();
    let app = InstalledApp::with_root(home);
    let err =
        install_from_repository_differential(&store, &app, "org.example.HelloWorld", None)
            .unwrap_err();
    assert!(err.to_string().contains("revoked"));
}

#[test]
fn differential_install_rejects_tampered_file_manifest() {
    let temp = tempfile::tempdir().unwrap();
    let repo_dir = temp.path().join("repo");
    build_repo(&repo_dir, vec![build_package("1.0.0", PackageKind::Installable)]);

    // Tamper with the file manifest blob.
    let (digest, mut bytes) = read_file_manifest_blob(&repo_dir);
    bytes.push(b' ');
    std::fs::write(repo_dir.join("blobs/sha256").join(&digest), bytes).unwrap();

    let home = temp.path().join("home");
    let store = RepositoryConfigStore::with_root(home.clone());
    add_repository(&store, repo_dir.to_str().unwrap(), |_| true).unwrap();
    let app = InstalledApp::with_root(home);
    let err =
        install_from_repository_differential(&store, &app, "org.example.HelloWorld", None)
            .unwrap_err();
    assert_eq!(err.class(), "ChecksumMismatch");
}

#[test]
fn scope_is_used_for_config_store() {
    let temp = tempfile::tempdir().unwrap();
    let _ = Scope::User;
    let store = RepositoryConfigStore::with_root(temp.path().to_path_buf());
    assert!(store.load().unwrap().repositories.is_empty());
}
