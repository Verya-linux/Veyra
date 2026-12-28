//! `veyra-manager` — the Veyra GUI manager.
//!
//! A native desktop application (egui/eframe) for managing installed
//! applications, permissions, Runtimes, repositories, and inspecting the host
//! security state. It uses the same core crates as the `veyr` CLI.

use std::path::PathBuf;

use eframe::egui;
use egui::{Color32, RichText};

use veyra_core::Scope;
use veyra_manifest::permissions::PermissionState;
use veyra_manifest::ApplicationManifest;
use veyra_package::Package;
use veyra_repository::{
    add_repository, install_from_repository_differential, refresh_repository, search_repositories,
    RepositoryConfigStore,
};
use veyra_runtime::{RuntimeBundle, RuntimeStore};
use veyra_sandbox::{inspect_host, MechanismState};
use veyra_security::describe_permissions;
use veyra_storage::InstalledApp;

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Veyra Manager")
            .with_inner_size([1080.0, 720.0])
            .with_min_inner_size([820.0, 540.0]),
        ..Default::default()
    };
    eframe::run_native(
        "Veyra Manager",
        options,
        Box::new(|_cc| Ok(Box::new(ManagerApp::new()))),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Applications,
    Runtimes,
    Repositories,
    Security,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModeChoice {
    Default,
    Sandbox,
    Portable,
}

impl ModeChoice {
    fn label(self) -> &'static str {
        match self {
            ModeChoice::Default => "Default",
            ModeChoice::Sandbox => "Sandbox",
            ModeChoice::Portable => "Portable",
        }
    }
}

struct ManagerApp {
    scope: Scope,
    tab: Tab,
    status: String,
    error: Option<String>,
    installed: Vec<InstalledRow>,
    selected_app: Option<String>,
    selected_permissions: Vec<PermissionRow>,
    selected_manifest: Option<ApplicationManifest>,
    runtimes: Vec<RuntimeRow>,
    repositories: Vec<RepositoryRow>,
    search_query: String,
    search_results: Vec<SearchRow>,
    install_package_path: String,
    install_runtime_path: String,
    repo_location: String,
    host: HostView,
    mode: ModeChoice,
    run_args: String,
    /// Pending confirmation for destructive actions.
    confirm_remove: Option<String>,
    confirm_rollback: Option<String>,
}

struct InstalledRow {
    id: String,
    name: String,
    version: String,
    kind: String,
    deployments: Vec<String>,
}

struct PermissionRow {
    id: String,
    description: String,
    state: PermissionState,
}

struct RuntimeRow {
    id: String,
    version: String,
    modules: Vec<String>,
    abi_family: String,
    abi_revision: u32,
}

struct RepositoryRow {
    name: String,
    location: String,
    kind: String,
    priority: Option<u8>,
}

struct SearchRow {
    repository: String,
    id: String,
    name: String,
    versions: Vec<String>,
    summary: Option<String>,
}

struct HostView {
    label: String,
    mechanisms: Vec<(String, bool)>,
    bubblewrap: bool,
    linux: bool,
    notes: Vec<String>,
}

impl ManagerApp {
    fn new() -> Self {
        let mut app = ManagerApp {
            scope: Scope::User,
            tab: Tab::Applications,
            status: String::new(),
            error: None,
            installed: Vec::new(),
            selected_app: None,
            selected_permissions: Vec::new(),
            selected_manifest: None,
            runtimes: Vec::new(),
            repositories: Vec::new(),
            search_query: String::new(),
            search_results: Vec::new(),
            install_package_path: String::new(),
            install_runtime_path: String::new(),
            repo_location: String::new(),
            host: HostView {
                label: "S0".to_string(),
                mechanisms: Vec::new(),
                bubblewrap: false,
                linux: false,
                notes: Vec::new(),
            },
            mode: ModeChoice::Default,
            run_args: String::new(),
            confirm_remove: None,
            confirm_rollback: None,
        };
        app.refresh_all();
        app
    }

    fn refresh_all(&mut self) {
        self.refresh_installed();
        self.refresh_runtimes();
        self.refresh_repositories();
        self.refresh_host();
    }

    fn refresh_installed(&mut self) {
        let app = InstalledApp::new(self.scope);
        match app.list() {
            Ok(list) => {
                self.installed = list
                    .into_iter()
                    .map(|a| InstalledRow {
                        id: a.id,
                        name: a.name,
                        version: a.version,
                        kind: a.kind,
                        deployments: a.deployments,
                    })
                    .collect();
                if let Some(selected) = &self.selected_app {
                    if !self.installed.iter().any(|a| &a.id == selected) {
                        self.selected_app = None;
                        self.selected_permissions.clear();
                        self.selected_manifest = None;
                    }
                }
                if self.selected_app.is_none() {
                    if let Some(first) = self.installed.first() {
                        let id = first.id.clone();
                        self.select_app(&id);
                    }
                }
            }
            Err(err) => self.set_error(err.to_string()),
        }
    }

    fn select_app(&mut self, id: &str) {
        self.selected_app = Some(id.to_string());
        self.selected_permissions.clear();
        self.selected_manifest = None;
        let app = InstalledApp::new(self.scope);
        let deployment = match app.current_deployment(id) {
            Ok(d) => d,
            Err(err) => {
                self.set_error(err.to_string());
                return;
            }
        };
        let manifest_path = deployment.dir.join("application.json");
        let bytes = match std::fs::read(&manifest_path) {
            Ok(b) => b,
            Err(err) => {
                self.set_error(format!("cannot read application.json: {err}"));
                return;
            }
        };
        let manifest = match ApplicationManifest::from_json(&bytes) {
            Ok(m) => m,
            Err(err) => {
                self.set_error(err.to_string());
                return;
            }
        };
        let perms = manifest
            .permissions
            .clone()
            .unwrap_or_else(veyra_runner::default_permissions);
        self.selected_permissions = describe_permissions(&perms)
            .into_iter()
            .filter_map(|line| {
                let state = perms.state(&line.id)?;
                Some(PermissionRow {
                    id: line.id,
                    description: line.description,
                    state,
                })
            })
            .collect();
        self.selected_manifest = Some(manifest);
    }

    fn refresh_runtimes(&mut self) {
        let store = RuntimeStore::new(self.scope);
        match store.list() {
            Ok(list) => {
                self.runtimes = list
                    .into_iter()
                    .map(|r| RuntimeRow {
                        id: r.id,
                        version: r.version,
                        modules: r.modules,
                        abi_family: r.abi_family,
                        abi_revision: r.abi_revision,
                    })
                    .collect();
            }
            Err(err) => self.set_error(err.to_string()),
        }
    }

    fn refresh_repositories(&mut self) {
        let store = RepositoryConfigStore::new(self.scope);
        match store.load() {
            Ok(file) => {
                self.repositories = file
                    .repositories
                    .into_iter()
                    .map(|r| RepositoryRow {
                        name: r.name,
                        location: r.location,
                        kind: r.kind,
                        priority: r.priority_override,
                    })
                    .collect();
            }
            Err(err) => self.set_error(err.to_string()),
        }
    }

    fn refresh_host(&mut self) {
        let host = inspect_host();
        self.host = HostView {
            label: host.state.derived_label().to_string(),
            mechanisms: host
                .state
                .mechanisms
                .iter()
                .map(|(name, state)| (name.clone(), *state == MechanismState::Available))
                .collect(),
            bubblewrap: host.bubblewrap,
            linux: host.linux,
            notes: host.notes,
        };
    }

    fn set_error(&mut self, message: String) {
        self.error = Some(message);
    }

    fn set_status(&mut self, message: impl Into<String>) {
        self.status = message.into();
        self.error = None;
    }

    fn run_selected(&mut self) {
        let Some(id) = self.selected_app.clone() else {
            return;
        };
        let mode = match self.mode {
            ModeChoice::Default => None,
            ModeChoice::Sandbox => Some(veyra_manifest::ExecutionMode::Sandbox),
            ModeChoice::Portable => Some(veyra_manifest::ExecutionMode::Portable),
        };
        let args: Vec<String> = self
            .run_args
            .split_whitespace()
            .map(|s| s.to_string())
            .collect();
        let options = veyra_runner::RunOptions {
            mode,
            portable_profile: veyra_sandbox::PortableProfile::None,
            entrypoint: None,
            args,
        };
        match veyra_runner::run_installed(self.scope, &id, &options) {
            Ok(result) => {
                let code = result.status.code().unwrap_or(-1);
                let label = result.security_state.derived_label();
                self.set_status(format!("{id} exited with status {code} (security {label})"));
            }
            Err(err) => self.set_error(err.to_string()),
        }
    }

    fn set_permission(&mut self, permission: &str, state: PermissionState) {
        let Some(id) = self.selected_app.clone() else {
            return;
        };
        let app = InstalledApp::new(self.scope);
        let deployment = match app.current_deployment(&id) {
            Ok(d) => d,
            Err(err) => {
                self.set_error(err.to_string());
                return;
            }
        };
        let manifest_path = deployment.dir.join("application.json");
        let bytes = match std::fs::read(&manifest_path) {
            Ok(b) => b,
            Err(err) => {
                self.set_error(format!("cannot read application.json: {err}"));
                return;
            }
        };
        let mut manifest = match ApplicationManifest::from_json(&bytes) {
            Ok(m) => m,
            Err(err) => {
                self.set_error(err.to_string());
                return;
            }
        };
        let perms = manifest
            .permissions
            .get_or_insert_with(veyra_runner::default_permissions);
        if let Err(err) = perms.set_state(permission, state) {
            self.set_error(err.to_string());
            return;
        }
        let json = match manifest.to_json_pretty() {
            Ok(j) => j,
            Err(err) => {
                self.set_error(err.to_string());
                return;
            }
        };
        if let Err(err) = std::fs::write(&manifest_path, json) {
            self.set_error(format!("cannot write application.json: {err}"));
            return;
        }
        self.set_status(format!("set {permission} = {}", state_label(state)));
        self.select_app(&id);
    }

    fn remove_selected(&mut self) {
        let Some(id) = self.selected_app.clone() else {
            return;
        };
        let app = InstalledApp::new(self.scope);
        match app.remove(&id) {
            Ok(()) => {
                self.selected_app = None;
                self.set_status(format!("removed {id}"));
                self.refresh_installed();
            }
            Err(err) => self.set_error(err.to_string()),
        }
    }

    fn rollback_selected(&mut self) {
        let Some(id) = self.selected_app.clone() else {
            return;
        };
        let app = InstalledApp::new(self.scope);
        match app.rollback(&id) {
            Ok(version) => {
                self.set_status(format!("rolled back {id} to {version}"));
                self.refresh_installed();
                self.select_app(&id);
            }
            Err(err) => self.set_error(err.to_string()),
        }
    }

    fn verify_selected(&mut self) {
        let Some(id) = self.selected_app.clone() else {
            return;
        };
        let app = InstalledApp::new(self.scope);
        match app.current_deployment(&id).and_then(|d| d.verify(&app.store)) {
            Ok(()) => self.set_status(format!("{id}: verification ok")),
            Err(err) => self.set_error(err.to_string()),
        }
    }

    fn gc(&mut self) {
        let app = InstalledApp::new(self.scope);
        match app.gc() {
            Ok(removed) => {
                self.set_status(format!("removed {removed} unreferenced object(s)"));
                self.refresh_installed();
            }
            Err(err) => self.set_error(err.to_string()),
        }
    }

    fn install_package_file(&mut self, path: &str) {
        let path = PathBuf::from(path.trim());
        let package = match Package::open(&path) {
            Ok(p) => p,
            Err(err) => {
                self.set_error(err.to_string());
                return;
            }
        };
        if package.descriptor.kind != veyra_package::PackageKind::Installable {
            self.set_error("only .vapply packages can be installed".to_string());
            return;
        }
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(err) => {
                self.set_error(format!("cannot read package: {err}"));
                return;
            }
        };
        let digest = veyra_core::hash::sha256_bytes(&bytes);
        let app = InstalledApp::new(self.scope);
        match app.install(&package, &digest) {
            Ok(deployment) => {
                self.set_status(format!(
                    "installed {} {}",
                    deployment.manifest.id, deployment.manifest.version
                ));
                self.refresh_installed();
            }
            Err(err) => self.set_error(err.to_string()),
        }
    }

    fn install_runtime_file(&mut self, path: &str) {
        let path = PathBuf::from(path.trim());
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(err) => {
                self.set_error(format!("cannot read runtime bundle: {err}"));
                return;
            }
        };
        let bundle = match RuntimeBundle::from_bytes(&bytes) {
            Ok(b) => b,
            Err(err) => {
                self.set_error(err.to_string());
                return;
            }
        };
        let store = RuntimeStore::new(self.scope);
        match store.install(&bundle) {
            Ok(installed) => {
                self.set_status(format!(
                    "installed runtime {} {}",
                    installed.id, installed.version
                ));
                self.refresh_runtimes();
            }
            Err(err) => self.set_error(err.to_string()),
        }
    }

    fn remove_runtime(&mut self, id: &str, version: &str) {
        let store = RuntimeStore::new(self.scope);
        match store.remove(id, version, false) {
            Ok(affected) => {
                let mut message = format!("removed runtime {id} {version}");
                if !affected.is_empty() {
                    message.push_str(&format!(" (affected: {})", affected.join(", ")));
                }
                self.set_status(message);
                self.refresh_runtimes();
            }
            Err(err) => self.set_error(err.to_string()),
        }
    }

    fn add_repository(&mut self, location: &str) {
        let store = RepositoryConfigStore::new(self.scope);
        match add_repository(&store, location.trim(), |_| true) {
            Ok(config) => {
                self.set_status(format!("added repository '{}'", config.name));
                self.refresh_repositories();
            }
            Err(err) => self.set_error(err.to_string()),
        }
    }

    fn remove_repository(&mut self, name: &str) {
        let store = RepositoryConfigStore::new(self.scope);
        match store.remove(name) {
            Ok(_) => {
                self.set_status(format!("removed repository '{name}'"));
                self.refresh_repositories();
            }
            Err(err) => self.set_error(err.to_string()),
        }
    }

    fn refresh_repositories_metadata(&mut self) {
        let store = RepositoryConfigStore::new(self.scope);
        let names: Vec<String> = self.repositories.iter().map(|r| r.name.clone()).collect();
        let mut ok = 0;
        for name in &names {
            match refresh_repository(&store, name) {
                Ok(_) => ok += 1,
                Err(err) => self.set_error(err.to_string()),
            }
        }
        if ok > 0 {
            self.set_status(format!("refreshed {ok} repository(ies)"));
        }
    }

    fn search(&mut self) {
        let store = RepositoryConfigStore::new(self.scope);
        match search_repositories(&store, &self.search_query) {
            Ok(results) => {
                self.search_results = results
                    .into_iter()
                    .map(|(repository, entry)| SearchRow {
                        repository,
                        id: entry.id,
                        name: entry.name,
                        versions: entry.versions,
                        summary: entry.summary,
                    })
                    .collect();
                self.set_status(format!("{} result(s)", self.search_results.len()));
            }
            Err(err) => self.set_error(err.to_string()),
        }
    }

    fn install_from_repository(&mut self, id: &str) {
        let store = RepositoryConfigStore::new(self.scope);
        let app = InstalledApp::new(self.scope);
        match install_from_repository_differential(&store, &app, id, None) {
            Ok(result) => {
                self.set_status(format!(
                    "installed {} {} from '{}' ({} fetched, {} reused)",
                    result.deployment.manifest.id,
                    result.deployment.manifest.version,
                    result.repository,
                    result.fetched_blobs,
                    result.reused_blobs
                ));
                self.refresh_installed();
            }
            Err(err) => self.set_error(err.to_string()),
        }
    }
}

fn state_label(state: PermissionState) -> &'static str {
    match state {
        PermissionState::Allow => "allow",
        PermissionState::Deny => "deny",
        PermissionState::Ask => "ask",
    }
}

fn state_color(state: PermissionState) -> Color32 {
    match state {
        PermissionState::Allow => Color32::from_rgb(0x3f, 0xb9, 0x50),
        PermissionState::Ask => Color32::from_rgb(0xd9, 0x9a, 0x2b),
        PermissionState::Deny => Color32::from_rgb(0xd9, 0x4a, 0x4a),
    }
}

impl eframe::App for ManagerApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();

        egui::Panel::top("top_bar").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading("Veyra Manager");
                ui.separator();
                for (tab, label) in [
                    (Tab::Applications, "Applications"),
                    (Tab::Runtimes, "Runtimes"),
                    (Tab::Repositories, "Repositories"),
                    (Tab::Security, "Security"),
                ] {
                    if ui.selectable_label(self.tab == tab, label).clicked() {
                        self.tab = tab;
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Refresh").clicked() {
                        self.refresh_all();
                    }
                    ui.label(
                        RichText::new(format!("host {}", self.host.label))
                            .monospace()
                            .color(Color32::from_rgb(0x8a, 0x9a, 0xb0)),
                    );
                });
            });
        });

        egui::Panel::bottom("status_bar").show(ui, |ui| {
            ui.horizontal(|ui| {
                if let Some(err) = &self.error {
                    ui.colored_label(Color32::from_rgb(0xd9, 0x4a, 0x4a), format!("error: {err}"));
                } else if !self.status.is_empty() {
                    ui.label(&self.status);
                } else {
                    ui.weak("Ready");
                }
            });
        });

        egui::CentralPanel::default().show(ui, |ui| match self.tab {
            Tab::Applications => self.applications_tab(ui),
            Tab::Runtimes => self.runtimes_tab(ui),
            Tab::Repositories => self.repositories_tab(ui),
            Tab::Security => self.security_tab(ui),
        });

        let _ = ctx;
    }
}

impl ManagerApp {
    fn applications_tab(&mut self, ui: &mut egui::Ui) {
        egui::Panel::left("app_list")
            .resizable(true)
            .default_size(300.0)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.strong("Installed applications");
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("GC").clicked() {
                            self.gc();
                        }
                    });
                });
                ui.separator();
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.install_package_path)
                            .hint_text(".vapply path")
                            .desired_width(190.0),
                    );
                    if ui.small_button("Install").clicked() {
                        let path = self.install_package_path.clone();
                        self.install_package_file(&path);
                    }
                });
                ui.separator();
                if self.installed.is_empty() {
                    ui.weak("No applications installed.");
                }
                let mut clicked: Option<String> = None;
                egui::ScrollArea::vertical().show(ui, |ui| {
                    for app in &self.installed {
                        let selected = self.selected_app.as_deref() == Some(app.id.as_str());
                        let text = format!("{}  {}", app.name, app.version);
                        if ui.selectable_label(selected, text).clicked() {
                            clicked = Some(app.id.clone());
                        }
                        ui.weak(&app.id);
                        ui.add_space(4.0);
                    }
                });
                if let Some(id) = clicked {
                    self.select_app(&id);
                }
            });

        egui::CentralPanel::default().show(ui, |ui| {
            let Some(id) = self.selected_app.clone() else {
                ui.weak("Select an application to view details.");
                return;
            };
            let Some(manifest) = self.selected_manifest.clone() else {
                ui.weak("No manifest available.");
                return;
            };

            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.heading(&manifest.name);
                ui.label(RichText::new(&manifest.id).monospace());
                if let Some(desc) = &manifest.description {
                    ui.label(desc);
                }
                ui.add_space(6.0);

                egui::Grid::new("app_details")
                    .num_columns(2)
                    .striped(true)
                    .show(ui, |ui| {
                        ui.strong("Version");
                        ui.label(&manifest.version);
                        ui.end_row();
                        ui.strong("Architecture");
                        ui.label(manifest.architecture.join(", "));
                        ui.end_row();
                        ui.strong("Runtime");
                        ui.label(format!(
                            "{} {} ({:?})",
                            manifest.runtime.id, manifest.runtime.version, manifest.runtime.mode
                        ));
                        ui.end_row();
                        ui.strong("Entrypoint");
                        ui.label(&manifest.entrypoint.command);
                        ui.end_row();
                        if let Some(row) = self.installed.iter().find(|a| a.id == id) {
                            ui.strong("Kind");
                            ui.label(&row.kind);
                            ui.end_row();
                            ui.strong("Deployments");
                            ui.label(row.deployments.join(", "));
                            ui.end_row();
                        }
                    });

                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    ui.strong("Run");
                    egui::ComboBox::from_id_salt("run_mode")
                        .selected_text(self.mode.label())
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut self.mode, ModeChoice::Default, "Default");
                            ui.selectable_value(&mut self.mode, ModeChoice::Sandbox, "Sandbox");
                            ui.selectable_value(&mut self.mode, ModeChoice::Portable, "Portable");
                        });
                    ui.label("Args:");
                    ui.add(egui::TextEdit::singleline(&mut self.run_args).desired_width(180.0));
                    if ui.button("Run").clicked() {
                        self.run_selected();
                    }
                });

                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if ui.button("Verify").clicked() {
                        self.verify_selected();
                    }
                    if ui.button("Rollback").clicked() {
                        self.confirm_rollback = Some(id.clone());
                    }
                    if ui.button("Remove").clicked() {
                        self.confirm_remove = Some(id.clone());
                    }
                });

                ui.add_space(12.0);
                ui.strong("Permissions");
                ui.separator();
                if self.selected_permissions.is_empty() {
                    ui.weak("No permissions declared.");
                }
                egui::Grid::new("permission_grid")
                    .num_columns(4)
                    .striped(true)
                    .show(ui, |ui| {
                        ui.strong("Permission");
                        ui.strong("Description");
                        ui.strong("State");
                        ui.strong("Change");
                        ui.end_row();
                        let mut changes: Vec<(String, PermissionState)> = Vec::new();
                        for perm in &self.selected_permissions {
                            ui.label(RichText::new(&perm.id).monospace());
                            ui.label(&perm.description);
                            ui.colored_label(
                                state_color(perm.state),
                                state_label(perm.state),
                            );
                            ui.horizontal(|ui| {
                                for (state, label) in [
                                    (PermissionState::Allow, "Allow"),
                                    (PermissionState::Deny, "Deny"),
                                    (PermissionState::Ask, "Ask"),
                                ] {
                                    if ui
                                        .selectable_label(perm.state == state, label)
                                        .clicked()
                                    {
                                        changes.push((perm.id.clone(), state));
                                    }
                                }
                            });
                            ui.end_row();
                        }
                        for (permission, state) in changes {
                            self.set_permission(&permission, state);
                        }
                    });
            });
        });

        if let Some(id) = self.confirm_remove.clone() {
            egui::Window::new("Remove application")
                .collapsible(false)
                .resizable(false)
                .show(ui.ctx(), |ui| {
                    ui.label(format!("Remove {id} and all its deployments?"));
                    ui.horizontal(|ui| {
                        if ui.button("Remove").clicked() {
                            self.confirm_remove = None;
                            self.remove_selected();
                        }
                        if ui.button("Cancel").clicked() {
                            self.confirm_remove = None;
                        }
                    });
                });
        }
        if let Some(id) = self.confirm_rollback.clone() {
            egui::Window::new("Rollback application")
                .collapsible(false)
                .resizable(false)
                .show(ui.ctx(), |ui| {
                    ui.label(format!("Roll back {id} to the previous deployment?"));
                    ui.horizontal(|ui| {
                        if ui.button("Rollback").clicked() {
                            self.confirm_rollback = None;
                            self.rollback_selected();
                        }
                        if ui.button("Cancel").clicked() {
                            self.confirm_rollback = None;
                        }
                    });
                });
        }
    }

    fn runtimes_tab(&mut self, ui: &mut egui::Ui) {
        ui.heading("Runtimes");
        ui.separator();
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.install_runtime_path)
                    .hint_text(".vrt bundle path")
                    .desired_width(280.0),
            );
            if ui.button("Install runtime").clicked() {
                let path = self.install_runtime_path.clone();
                self.install_runtime_file(&path);
            }
        });
        ui.add_space(6.0);
        if self.runtimes.is_empty() {
            ui.weak("No Runtimes installed.");
        }
        egui::Grid::new("runtime_grid")
            .num_columns(5)
            .striped(true)
            .show(ui, |ui| {
                ui.strong("Runtime");
                ui.strong("Version");
                ui.strong("Modules");
                ui.strong("ABI");
                ui.strong("");
                ui.end_row();
                let mut remove: Option<(String, String)> = None;
                for rt in &self.runtimes {
                    ui.label(RichText::new(&rt.id).monospace());
                    ui.label(&rt.version);
                    ui.label(rt.modules.join(", "));
                    ui.label(format!("{} r{}", rt.abi_family, rt.abi_revision));
                    if ui.small_button("Remove").clicked() {
                        remove = Some((rt.id.clone(), rt.version.clone()));
                    }
                    ui.end_row();
                }
                if let Some((id, version)) = remove {
                    self.remove_runtime(&id, &version);
                }
            });
    }

    fn repositories_tab(&mut self, ui: &mut egui::Ui) {
        ui.heading("Repositories");
        ui.separator();
        ui.horizontal(|ui| {
            if ui.button("Refresh metadata").clicked() {
                self.refresh_repositories_metadata();
            }
            ui.separator();
            ui.add(
                egui::TextEdit::singleline(&mut self.repo_location)
                    .hint_text("repository directory or URL")
                    .desired_width(280.0),
            );
            if ui.button("Add repository").clicked() {
                let location = self.repo_location.clone();
                self.add_repository(&location);
            }
        });
        if self.repositories.is_empty() {
            ui.weak("No repositories configured.");
        }
        egui::Grid::new("repo_grid")
            .num_columns(5)
            .striped(true)
            .show(ui, |ui| {
                ui.strong("Name");
                ui.strong("Location");
                ui.strong("Kind");
                ui.strong("Priority");
                ui.strong("");
                ui.end_row();
                let mut remove: Option<String> = None;
                for repo in &self.repositories {
                    ui.label(&repo.name);
                    ui.label(RichText::new(&repo.location).monospace());
                    ui.label(&repo.kind);
                    ui.label(
                        repo.priority
                            .map(|p| p.to_string())
                            .unwrap_or_else(|| "-".to_string()),
                    );
                    if ui.small_button("Remove").clicked() {
                        remove = Some(repo.name.clone());
                    }
                    ui.end_row();
                }
                if let Some(name) = remove {
                    self.remove_repository(&name);
                }
            });

        ui.add_space(12.0);
        ui.strong("Search");
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.search_query)
                    .hint_text("application name or ID")
                    .desired_width(280.0),
            );
            if ui.button("Search").clicked() {
                self.search();
            }
        });
        if !self.search_results.is_empty() {
            egui::Grid::new("search_grid")
                .num_columns(5)
                .striped(true)
                .show(ui, |ui| {
                    ui.strong("Application");
                    ui.strong("ID");
                    ui.strong("Versions");
                    ui.strong("Repository");
                    ui.strong("");
                    ui.end_row();
                    let mut install: Option<String> = None;
                    for row in &self.search_results {
                        let name = ui.label(&row.name);
                        if let Some(summary) = &row.summary {
                            name.on_hover_text(summary);
                        }
                        ui.label(RichText::new(&row.id).monospace());
                        ui.label(row.versions.join(", "));
                        ui.label(&row.repository);
                        if ui.small_button("Install").clicked() {
                            install = Some(row.id.clone());
                        }
                        ui.end_row();
                    }
                    if let Some(id) = install {
                        self.install_from_repository(&id);
                    }
                });
        }
    }

    fn security_tab(&mut self, ui: &mut egui::Ui) {
        ui.heading("Host security");
        ui.separator();
        ui.label(format!("Derived security label: {}", self.host.label));
        ui.label(format!(
            "Platform: {} (bubblewrap: {})",
            if self.host.linux { "Linux" } else { "non-Linux" },
            if self.host.bubblewrap { "found" } else { "not found" }
        ));
        ui.add_space(8.0);
        egui::Grid::new("mechanism_grid")
            .num_columns(2)
            .striped(true)
            .show(ui, |ui| {
                ui.strong("Mechanism");
                ui.strong("State");
                ui.end_row();
                for (name, available) in &self.host.mechanisms {
                    ui.label(RichText::new(name).monospace());
                    if *available {
                        ui.colored_label(Color32::from_rgb(0x3f, 0xb9, 0x50), "available");
                    } else {
                        ui.colored_label(Color32::from_rgb(0xd9, 0x4a, 0x4a), "unavailable");
                    }
                    ui.end_row();
                }
            });
        if !self.host.notes.is_empty() {
            ui.add_space(8.0);
            ui.strong("Notes");
            for note in &self.host.notes {
                ui.label(format!("- {note}"));
            }
        }
    }
}
