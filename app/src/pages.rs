//! Subsystem pages: services, startup, debloat, power, network, tools, cleanup,
//! backups, games. Every operation reads the real system and reports honestly.

use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::Arc;

use chrono::{DateTime, Local};
use skeptical_core::backup::manager::{record_activity, ActivityKind};
use skeptical_core::engine::needs_admin;
use skeptical_core::model::{Action, Category, Restart, Risk, ServiceStart, Tweak};
use skeptical_core::platform::{inventory, win};
use skeptical_core::util;
use slint::{ModelRc, VecModel};

use crate::controller::{show_error, toast, Pending};
use crate::*;

macro_rules! ctx {
    ($this:expr, $ui:expr) => {{
        (Arc::clone($this), $ui.as_weak())
    }};
}

impl crate::controller::Controller {
    // ------------------------------------------------------------------
    // Wiring
    // ------------------------------------------------------------------

    pub(crate) fn wire_subsystems(self: &Arc<Self>, ui: &AppWindow) {
        let bridge = ui.global::<Bridge>();

        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_refresh_services(move || {
                if let Some(ui) = weak.upgrade() {
                    controller.load_services(&ui);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_restart_explorer(move || {
                if let Some(ui) = weak.upgrade() {
                    controller.open_modal(
                        &ui,
                        "Restart Windows Explorer?",
                        "The taskbar and desktop will close and restart. Open File Explorer windows close; running applications are not affected. This applies many Explorer-related tweaks immediately.",
                        "Restart Explorer",
                        false,
                        Pending::RestartExplorer,
                    );
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_set_service_query(move |query| {
                if let Some(ui) = weak.upgrade() {
                    let query = query.to_lowercase();
                    let list = controller.services_cache.lock().unwrap().clone();
                    let filtered = list
                        .into_iter()
                        .filter(|service| {
                            query.trim().is_empty()
                                || service.display_name.to_lowercase().contains(&query)
                                || service.name.to_lowercase().contains(&query)
                        })
                        .collect();
                    controller.publish_service_rows(&ui, filtered);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_set_service(move |name, start| {
                let Some(ui) = weak.upgrade() else { return };
                let name = name.to_string();
                let start = match start.as_str() {
                    "Automatic" => ServiceStart::Automatic,
                    "Manual" => ServiceStart::Manual,
                    "Disabled" => ServiceStart::Disabled,
                    "Boot" => ServiceStart::Boot,
                    "System" => ServiceStart::System,
                    _ => return,
                };
                let display = controller
                    .services_cache
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|s| s.name == name)
                    .map(|s| s.display_name.clone())
                    .unwrap_or_else(|| name.clone());
                if start == ServiceStart::Disabled {
                    controller.open_modal(
                        &ui,
                        "Disable this service?",
                        &format!(
                            "{display} will no longer start automatically. Disabling a service that Windows or a device needs can break functionality. Skeptical backs up the current start mode so you can restore it."
                        ),
                        "Disable service",
                        true,
                        Pending::ServiceChange {
                            service: name,
                            display,
                            start,
                        },
                    );
                } else {
                    controller.change_service(&ui, name, display, start);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_refresh_tasks(move || {
                if let Some(ui) = weak.upgrade() {
                    controller.load_tasks(&ui);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_toggle_task(move |path| {
                let Some(ui) = weak.upgrade() else { return };
                let path = path.to_string();
                let task = controller
                    .tasks_cache
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|t| t.path == path)
                    .cloned();
                let Some(task) = task else { return };
                let enabled = !task.enabled;
                if !enabled {
                    controller.open_modal(
                        &ui,
                        "Disable this scheduled task?",
                        &format!(
                            "{} in {} will no longer run. Some tasks are needed for updates, maintenance or devices. Skeptical saves the original state so it can be restored.",
                            task.name, task.folder
                        ),
                        "Disable task",
                        false,
                        Pending::ToggleTask {
                            path,
                            name: task.name,
                            enabled,
                        },
                    );
                } else {
                    controller.change_task(&ui, path, task.name, enabled);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_refresh_startup(move || {
                if let Some(ui) = weak.upgrade() {
                    controller.load_startup(&ui);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_toggle_startup(move |index| {
                if let Some(ui) = weak.upgrade() {
                    controller.toggle_startup(&ui, index);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_refresh_appx(move || {
                if let Some(ui) = weak.upgrade() {
                    controller.load_appx(&ui);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_remove_appx(move |index| {
                let Some(ui) = weak.upgrade() else { return };
                let package = controller
                    .appx_cache
                    .lock()
                    .unwrap()
                    .get(index.max(0) as usize)
                    .cloned();
                let Some(package) = package else { return };
                controller.open_modal(
                    &ui,
                    "Remove this application?",
                    &format!(
                        "{} will be removed for the current Windows account. Some Windows components cannot be removed. Skeptical never removes system packages silently.",
                        package.name
                    ),
                    "Remove app",
                    true,
                    Pending::RemoveAppx {
                        package: package.package_full_name,
                        name: package.name,
                    },
                );
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_refresh_apps(move || {
                if let Some(ui) = weak.upgrade() {
                    controller.load_apps(&ui);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_uninstall_app(move |index| {
                let Some(ui) = weak.upgrade() else { return };
                let app = controller
                    .apps_cache
                    .lock()
                    .unwrap()
                    .get(index.max(0) as usize)
                    .cloned();
                let Some(app) = app else { return };
                if app.uninstall.trim().is_empty() {
                    toast(&ui, "warning", "No uninstaller", "This entry does not publish an uninstall command.");
                    return;
                }
                controller.open_modal(
                    &ui,
                    "Uninstall this application?",
                    &format!(
                        "{} will open its own uninstaller. Follow its prompts; Skeptical cannot undo an uninstall. Personal files are not touched unless the uninstaller asks.",
                        app.name
                    ),
                    "Open uninstaller",
                    true,
                    Pending::UninstallApp {
                        command: app.uninstall,
                        name: app.name,
                    },
                );
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_refresh_plans(move || {
                if let Some(ui) = weak.upgrade() {
                    controller.load_plans(&ui);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_activate_plan(move |guid| {
                if let Some(ui) = weak.upgrade() {
                    controller.activate_plan(&ui, guid.to_string());
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_create_plan(move || {
                if let Some(ui) = weak.upgrade() {
                    controller.create_plan(&ui);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_refresh_network(move || {
                if let Some(ui) = weak.upgrade() {
                    controller.load_network(&ui);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_set_dns(move |adapter| {
                if let Some(ui) = weak.upgrade() {
                    controller.set_dns(&ui, adapter.to_string());
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_flush_dns(move || {
                if let Some(ui) = weak.upgrade() {
                    controller.flush_dns(&ui);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_ping_host(move || {
                if let Some(ui) = weak.upgrade() {
                    controller.ping_host(&ui);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_refresh_drivers(move || {
                if let Some(ui) = weak.upgrade() {
                    controller.load_drivers(&ui);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_refresh_events(move || {
                if let Some(ui) = weak.upgrade() {
                    controller.load_events(&ui);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_run_tool(move |index| {
                if let Some(ui) = weak.upgrade() {
                    controller.run_tool(&ui, index);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_cleanup_refresh(move || {
                if let Some(ui) = weak.upgrade() {
                    controller.load_cleanup(&ui);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_cleanup_select_all(move || {
                if let Some(ui) = weak.upgrade() {
                    let ids: Vec<String> = controller
                        .cleanup_cache
                        .lock()
                        .unwrap()
                        .iter()
                        .map(|item| item.id.clone())
                        .collect();
                    controller.cleanup_selected.lock().unwrap().extend(ids);
                    let list = controller.cleanup_cache.lock().unwrap().clone();
                    controller.publish_cleanup(&ui, list);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_toggle_cleanup(move |id| {
                if let Some(ui) = weak.upgrade() {
                    controller.toggle_cleanup(&ui, id.to_string());
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_cleanup_run(move || {
                let Some(ui) = weak.upgrade() else { return };
                let ids: Vec<String> = controller.cleanup_selected.lock().unwrap().iter().cloned().collect();
                if ids.is_empty() {
                    toast(&ui, "warning", "Nothing selected", "Select at least one cleanup target.");
                    return;
                }
                let total = controller
                    .cleanup_cache
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|t| ids.contains(&t.id))
                    .map(|t| t.bytes)
                    .sum::<u64>();
                controller.open_modal(
                    &ui,
                    "Delete the selected cache files?",
                    &format!(
                        "Skeptical will empty {} known cache locations ({}). Files are deleted permanently. Personal documents, downloads and installed applications are never touched.",
                        ids.len(),
                        util::format_bytes(total)
                    ),
                    "Clean selected",
                    true,
                    Pending::Cleanup(ids),
                );
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_refresh_backups(move || {
                if let Some(ui) = weak.upgrade() {
                    controller.load_backups(&ui);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_restore_backup(move |index| {
                let Some(ui) = weak.upgrade() else { return };
                let item = controller.backups_cache.lock().unwrap().get(index.max(0) as usize).cloned();
                let Some(item) = item else { return };
                controller.open_modal(
                    &ui,
                    "Restore this backup?",
                    &format!(
                        "Skeptical will write the {} captured values from “{}” back to Windows and verify each one. Current settings are saved to a new backup first.",
                        item.file.entries.len(),
                        item.file.label
                    ),
                    "Restore backup",
                    false,
                    Pending::RestoreBackup(item.path),
                );
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_delete_backup(move |index| {
                let Some(ui) = weak.upgrade() else { return };
                let item = controller.backups_cache.lock().unwrap().get(index.max(0) as usize).cloned();
                let Some(item) = item else { return };
                controller.open_modal(
                    &ui,
                    "Delete this backup file?",
                    &format!(
                        "“{}” will be deleted permanently. The live Windows settings are not changed.",
                        item.file.label
                    ),
                    "Delete backup",
                    true,
                    Pending::DeleteBackup(item.path),
                );
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_export_backup(move |index| {
                if let Some(ui) = weak.upgrade() {
                    controller.export_backup(&ui, index);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_import_backup(move || {
                if let Some(ui) = weak.upgrade() {
                    controller.import_backup(&ui);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_refresh_games(move || {
                if let Some(ui) = weak.upgrade() {
                    controller.load_games(&ui);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_set_game_gpu(move |index, preference| {
                if let Some(ui) = weak.upgrade() {
                    controller.set_game_gpu(&ui, index, preference);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_open_graphics_settings(move || {
                let _ = &controller;
                let _ = std::process::Command::new("explorer.exe")
                    .arg("ms-settings:display-advancedgraphics")
                    .spawn();
                if let Some(ui) = weak.upgrade() {
                    toast(
                        &ui,
                        "success",
                        "Windows graphics settings opened",
                        "Per-app preferences on this page use the same documented setting.",
                    );
                }
            });
        }
    }

    // ------------------------------------------------------------------
    // Services and scheduled tasks
    // ------------------------------------------------------------------

    pub(crate) fn load_services(self: &Arc<Self>, ui: &AppWindow) {
        let weak = ui.as_weak();
        let controller = Arc::clone(self);
        ui.global::<Bridge>().set_services_loading(true);
        self.runtime.spawn(async move {
            let result = tokio::task::spawn_blocking(inventory::services).await;
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.global::<Bridge>().set_services_loading(false);
                match result {
                    Ok(Ok(list)) => controller.publish_services(&ui, list),
                    Ok(Err(error)) => {
                        show_error(&ui, "Could not read services", &error.to_string())
                    }
                    Err(error) => show_error(&ui, "Could not read services", &error.to_string()),
                }
            });
        });
    }

    fn publish_services(&self, ui: &AppWindow, list: Vec<inventory::ServiceInfo>) {
        *self.services_cache.lock().unwrap() = list.clone();
        self.publish_service_rows(ui, list);
    }

    fn publish_service_rows(&self, ui: &AppWindow, list: Vec<inventory::ServiceInfo>) {
        let rows: Vec<ServiceRow> = list
            .into_iter()
            .map(|s| ServiceRow {
                name: s.name.clone().into(),
                display: s.display_name.clone().into(),
                description: s.description.clone().into(),
                state: s.state.clone().into(),
                start: s.start_label().into(),
                can_edit: s.can_edit,
                running: s.state.eq_ignore_ascii_case("Running"),
            })
            .collect();
        ui.global::<Bridge>()
            .set_services(ModelRc::new(VecModel::from(rows)));
    }

    pub(crate) fn change_service(
        self: &Arc<Self>,
        ui: &AppWindow,
        service: String,
        display: String,
        start: ServiceStart,
    ) {
        let target = start.label();
        let tweak = Tweak::new(
            format!("managed-service-{service}"),
            format!("Set {display} to {target} startup"),
            Category::Services,
            Risk::Medium,
            Action::ServiceStart {
                service: service.clone(),
                start,
            },
        )
        .explain(format!(
            "Changes the service start mode for {display} to {target}. Windows services are the supported mechanism; Skeptical does not patch service executables. The original start mode is saved before the change."
        ))
        .benefit("Controls when this background service runs, reducing idle work when it is not needed.")
        .admin()
        .restart(Restart::Reboot)
        .tags(&["service", "startup"]);
        self.run_managed(ui, tweak, "Service updated", |this, ui| {
            this.load_services(ui)
        });
    }

    pub(crate) fn load_tasks(self: &Arc<Self>, ui: &AppWindow) {
        let weak = ui.as_weak();
        let controller = Arc::clone(self);
        self.runtime.spawn(async move {
            let result = tokio::task::spawn_blocking(inventory::scheduled_tasks).await;
            let _ = weak.upgrade_in_event_loop(move |ui| match result {
                Ok(Ok(list)) => controller.publish_tasks(&ui, list),
                Ok(Err(error)) => {
                    show_error(&ui, "Could not read scheduled tasks", &error.to_string())
                }
                Err(error) => show_error(&ui, "Could not read scheduled tasks", &error.to_string()),
            });
        });
    }

    fn publish_tasks(&self, ui: &AppWindow, list: Vec<inventory::TaskInfo>) {
        *self.tasks_cache.lock().unwrap() = list.clone();
        let rows: Vec<TaskRow> = list
            .into_iter()
            .map(|t| TaskRow {
                path: t.path.clone().into(),
                name: t.name.clone().into(),
                folder: t.folder.clone().into(),
                enabled: t.enabled,
                state: t.state.clone().into(),
            })
            .collect();
        ui.global::<Bridge>()
            .set_tasks(ModelRc::new(VecModel::from(rows)));
    }

    pub(crate) fn change_task(
        self: &Arc<Self>,
        ui: &AppWindow,
        path: String,
        name: String,
        enabled: bool,
    ) {
        let tweak = Tweak::new(
            format!("managed-task-{path}"),
            format!("{} scheduled task {name}", if enabled { "Enable" } else { "Disable" }),
            Category::Startup,
            Risk::Low,
            Action::ScheduledTask {
                path: path.clone(),
                disable: !enabled,
            },
        )
        .explain(format!(
            "Uses the Task Scheduler COM interface to {} “{name}”. The task definition is not deleted, and the previous enabled state is saved for rollback.",
            if enabled { "enable" } else { "disable" }
        ))
        .benefit("Prevents background tasks you do not need from running, while keeping the task definition intact.")
        .restart(Restart::None)
        .tags(&["task", "startup"]);
        self.run_managed(ui, tweak, "Scheduled task updated", |this, ui| {
            this.load_tasks(ui)
        });
    }

    // ------------------------------------------------------------------
    // Startup
    // ------------------------------------------------------------------

    pub(crate) fn load_startup(self: &Arc<Self>, ui: &AppWindow) {
        let controller = Arc::clone(self);
        self.offload(
            ui,
            || Ok(inventory::startup_entries()),
            move |ui, list| controller.publish_startup(ui, list),
        );
    }

    fn publish_startup(&self, ui: &AppWindow, list: Vec<inventory::StartupEntry>) {
        *self.startup_cache.lock().unwrap() = list.clone();
        let rows: Vec<StartupRow> = list
            .iter()
            .enumerate()
            .map(|(index, entry)| StartupRow {
                name: entry.name.clone().into(),
                command: entry.command.clone().into(),
                location: format!("{} · {}", entry.location, entry.kind).into(),
                enabled: entry.enabled,
                index: index as i32,
            })
            .collect();
        ui.global::<Bridge>()
            .set_startup(ModelRc::new(VecModel::from(rows)));
    }

    fn toggle_startup(self: &Arc<Self>, ui: &AppWindow, index: i32) {
        let entry = self
            .startup_cache
            .lock()
            .unwrap()
            .get(index.max(0) as usize)
            .cloned();
        let Some(entry) = entry else { return };
        let enabled = !entry.enabled;
        let name = entry.name.clone();
        let controller = Arc::clone(self);
        self.offload(
            ui,
            move || inventory::set_startup_enabled(&entry, enabled),
            move |ui, ()| {
                record_activity(
                    ActivityKind::Tool,
                    if enabled {
                        "Startup entry enabled"
                    } else {
                        "Startup entry disabled"
                    },
                    &name,
                    true,
                );
                controller.load_startup(ui);
                toast(
                    ui,
                    "success",
                    "Startup updated",
                    &format!(
                        "The entry will {} at sign-in.",
                        if enabled { "run" } else { "not run" }
                    ),
                );
            },
        );
    }

    // ------------------------------------------------------------------
    // Debloat
    // ------------------------------------------------------------------

    pub(crate) fn load_appx(self: &Arc<Self>, ui: &AppWindow) {
        let controller = Arc::clone(self);
        self.offload(ui, inventory::appx_packages, move |ui, list| {
            *controller.appx_cache.lock().unwrap() = list.clone();
            let rows: Vec<AppItem> = list
                .into_iter()
                .enumerate()
                .map(|(index, p)| AppItem {
                    name: p.name.clone().into(),
                    publisher: p.publisher.into(),
                    version: p.version.into(),
                    location: if p.install_location.is_empty() {
                        "Installed by Windows".into()
                    } else {
                        p.install_location.into()
                    },
                    kind: "Packaged".into(),
                    index: index as i32,
                    removable: true,
                })
                .collect();
            ui.global::<Bridge>()
                .set_appx(ModelRc::new(VecModel::from(rows)));
        });
    }

    pub(crate) fn load_apps(self: &Arc<Self>, ui: &AppWindow) {
        let controller = Arc::clone(self);
        self.offload(
            ui,
            || Ok(inventory::installed_apps()),
            move |ui, list| {
                *controller.apps_cache.lock().unwrap() = list.clone();
                let rows: Vec<AppItem> = list
                    .into_iter()
                    .enumerate()
                    .map(|(index, app)| AppItem {
                        name: app.name.clone().into(),
                        publisher: app.publisher.into(),
                        version: app.version.into(),
                        location: if app.location.is_empty() {
                            "Not reported".into()
                        } else {
                            app.location.into()
                        },
                        kind: "Desktop".into(),
                        index: index as i32,
                        removable: !app.uninstall.trim().is_empty(),
                    })
                    .collect();
                ui.global::<Bridge>()
                    .set_apps(ModelRc::new(VecModel::from(rows)));
            },
        );
    }

    pub(crate) fn remove_appx(self: &Arc<Self>, ui: &AppWindow, package: String, name: String) {
        let controller = Arc::clone(self);
        self.offload(
            ui,
            move || inventory::remove_appx(&package),
            move |ui, ()| {
                record_activity(ActivityKind::Tool, "Application removed", &name, true);
                controller.load_appx(ui);
                toast(
                    ui,
                    "success",
                    "Application removed",
                    &format!("{name} was removed for this account."),
                );
            },
        );
    }

    pub(crate) fn uninstall_app(self: &Arc<Self>, ui: &AppWindow, command: String, name: String) {
        let controller = Arc::clone(self);
        self.offload(
            ui,
            move || inventory::run_uninstaller(&command),
            move |ui, ()| {
                record_activity(ActivityKind::Tool, "Uninstaller started", &name, true);
                controller.load_apps(ui);
                toast(
                    ui,
                    "success",
                    "Uninstaller started",
                    "Follow the application's own prompts.",
                );
            },
        );
    }

    // ------------------------------------------------------------------
    // Power plans
    // ------------------------------------------------------------------

    pub(crate) fn load_plans(self: &Arc<Self>, ui: &AppWindow) {
        let controller = Arc::clone(self);
        self.offload(ui, win::power_plans, move |ui, list| {
            controller.publish_plans(ui, list)
        });
    }

    fn publish_plans(&self, ui: &AppWindow, plans: Vec<win::PowerPlan>) {
        let rows: Vec<PlanRow> = plans
            .into_iter()
            .map(|p| PlanRow {
                id: p.id.into(),
                name: p.name.into(),
                active: p.active,
            })
            .collect();
        ui.global::<Bridge>()
            .set_plans(ModelRc::new(VecModel::from(rows)));
    }

    fn activate_plan(self: &Arc<Self>, ui: &AppWindow, guid: String) {
        let controller = Arc::clone(self);
        let work_guid = guid.clone();
        self.offload(
            ui,
            move || win::set_power_plan(&work_guid),
            move |ui, ()| {
                record_activity(ActivityKind::Tool, "Power plan changed", &guid, true);
                controller.load_plans(ui);
                controller.refresh_hardware(ui, false);
                toast(
                    ui,
                    "success",
                    "Power plan activated",
                    "The new plan is active immediately.",
                );
            },
        );
    }

    fn create_plan(self: &Arc<Self>, ui: &AppWindow) {
        let controller = Arc::clone(self);
        self.offload(
            ui,
            move || {
                let plans = win::power_plans()?;
                let active = plans
                    .iter()
                    .find(|p| p.active)
                    .or_else(|| plans.first())
                    .ok_or_else(|| anyhow::anyhow!("No power plan is available"))?;
                let name = format!("Skeptical Custom {}", Local::now().format("%d %b"));
                let guid = win::duplicate_power_plan(&active.id, &name)?;
                win::set_power_plan(&guid)?;
                Ok(name)
            },
            move |ui, name| {
                record_activity(ActivityKind::Tool, "Power plan created", &name, true);
                controller.load_plans(ui);
                controller.refresh_hardware(ui, false);
                toast(
                    ui,
                    "success",
                    "Custom plan created",
                    "It is based on the active plan and is now selected.",
                );
            },
        );
    }

    // ------------------------------------------------------------------
    // Network
    // ------------------------------------------------------------------

    pub(crate) fn load_network(self: &Arc<Self>, ui: &AppWindow) {
        let controller = Arc::clone(self);
        self.offload(
            ui,
            || {
                let adapters = inventory::network_adapters()?;
                let proxy = inventory::proxy_state();
                let tcp = win::tcp_global().unwrap_or_else(|e| format!("Unavailable: {e}"));
                Ok((adapters, proxy, tcp))
            },
            move |ui, (adapters, proxy, tcp)| {
                let bridge = ui.global::<Bridge>();
                bridge.set_proxy_text(proxy.into());
                bridge.set_tcp_text(tcp.into());
                let rows: Vec<AdapterItem> = adapters
                    .into_iter()
                    .map(|a| AdapterItem {
                        name: a.name.into(),
                        description: a.description.into(),
                        status: a.status.into(),
                        speed: a.speed.into(),
                        dns: if a.dns.trim().is_empty() {
                            "Automatic".into()
                        } else {
                            a.dns.into()
                        },
                        ipv4: if a.ipv4.trim().is_empty() {
                            "—".into()
                        } else {
                            a.ipv4.into()
                        },
                    })
                    .collect();
                bridge.set_adapters(ModelRc::new(VecModel::from(rows)));
                let _ = &controller;
            },
        );
    }

    fn set_dns(self: &Arc<Self>, ui: &AppWindow, adapter: String) {
        if !win::is_admin() {
            show_error(
                ui,
                "Administrator rights required",
                "Relaunch Skeptical as administrator to change DNS servers.",
            );
            return;
        }
        let input = ui.global::<Bridge>().get_dns_input().to_string();
        let servers: Vec<String> = input
            .split(|c: char| c == ',' || c.is_whitespace())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        if servers.is_empty() || servers.len() > 2 {
            show_error(
                ui,
                "Invalid DNS list",
                "Enter one or two IPv4 or IPv6 addresses, separated by commas.",
            );
            return;
        }
        if servers
            .iter()
            .any(|s| s.parse::<std::net::IpAddr>().is_err())
        {
            show_error(
                ui,
                "Invalid DNS list",
                "Every entry must be a valid IP address.",
            );
            return;
        }
        let controller = Arc::clone(self);
        let server_text = servers.join(", ");
        self.offload(
            ui,
            move || {
                let refs: Vec<&str> = servers.iter().map(String::as_str).collect();
                inventory::set_dns(&adapter, &refs)
            },
            move |ui, ()| {
                record_activity(
                    ActivityKind::Tool,
                    "DNS servers changed",
                    &server_text,
                    true,
                );
                controller.load_network(ui);
                toast(
                    ui,
                    "success",
                    "DNS updated",
                    "The adapter now uses the new servers.",
                );
            },
        );
    }

    fn flush_dns(self: &Arc<Self>, ui: &AppWindow) {
        let controller = Arc::clone(self);
        self.offload(ui, win::flush_dns, move |ui, ()| {
            let _ = &controller;
            record_activity(
                ActivityKind::Tool,
                "DNS cache flushed",
                "All resolvers cleared",
                true,
            );
            toast(
                ui,
                "success",
                "DNS cache flushed",
                "The resolver cache is empty.",
            );
        });
    }

    fn ping_host(self: &Arc<Self>, ui: &AppWindow) {
        let controller = Arc::clone(self);
        self.offload(
            ui,
            || win::ping_latency("1.1.1.1"),
            move |ui, latency| {
                let _ = &controller;
                ui.global::<Bridge>()
                    .set_ping_text(format!("{latency:.0} ms to 1.1.1.1").into());
                toast(
                    ui,
                    "success",
                    "Latency measured",
                    &format!("Round trip: {latency:.0} ms"),
                );
            },
        );
    }

    // ------------------------------------------------------------------
    // Drivers and events
    // ------------------------------------------------------------------

    pub(crate) fn load_drivers(self: &Arc<Self>, ui: &AppWindow) {
        let controller = Arc::clone(self);
        self.offload(ui, inventory::drivers, move |ui, list| {
            let rows: Vec<DriverItem> = list
                .into_iter()
                .map(|d| DriverItem {
                    device: d.device.into(),
                    class: d.class.into(),
                    manufacturer: d.manufacturer.into(),
                    version: d.version.into(),
                    date: d.date.into(),
                })
                .collect();
            ui.global::<Bridge>()
                .set_drivers(ModelRc::new(VecModel::from(rows)));
            let _ = &controller;
        });
    }

    pub(crate) fn load_events(self: &Arc<Self>, ui: &AppWindow) {
        let controller = Arc::clone(self);
        self.offload(ui, inventory::recent_errors, move |ui, list| {
            let rows: Vec<EventItem> = list
                .into_iter()
                .map(|e| EventItem {
                    time: e.time.into(),
                    source: format!("{} · {}", e.source, e.id).into(),
                    message: e.message.into(),
                    level: e.level.into(),
                })
                .collect();
            ui.global::<Bridge>()
                .set_events(ModelRc::new(VecModel::from(rows)));
            let _ = &controller;
        });
        let weak = ui.as_weak();
        let controller = Arc::clone(self);
        self.runtime.spawn(async move {
            if let Ok(Ok(count)) =
                tokio::task::spawn_blocking(inventory::pending_updates_count).await
            {
                let _ = weak.upgrade_in_event_loop(move |ui| {
                    let _ = &controller;
                    ui.global::<Bridge>()
                        .set_update_count(count.to_string().into());
                    ui.global::<Bridge>()
                        .set_reboot_state(if win::reboot_required() {
                            "Restart pending".into()
                        } else {
                            "No restart pending".into()
                        });
                });
            }
        });
    }

    // ------------------------------------------------------------------
    // System tools
    // ------------------------------------------------------------------

    fn run_tool(self: &Arc<Self>, ui: &AppWindow, index: i32) {
        if self.tool_running.swap(true, Ordering::SeqCst) {
            toast(
                ui,
                "warning",
                "A tool is already running",
                "Wait for the current operation to finish.",
            );
            return;
        }
        if index == 5 {
            self.tool_running.store(false, Ordering::SeqCst);
            let pending = win::reboot_required();
            ui.global::<Bridge>().set_reboot_state(
                if pending {
                    "Restart pending"
                } else {
                    "No restart pending"
                }
                .into(),
            );
            ui.global::<Bridge>()
                .set_tool_status("Restart check complete".into());
            ui.global::<Bridge>().set_tool_output(
                if pending {
                    "Windows has pending updates or changes that require a restart."
                } else {
                    "No pending restart was reported by Windows."
                }
                .into(),
            );
            return;
        }
        if index == 6 {
            let weak = ui.as_weak();
            let controller = Arc::clone(self);
            ui.global::<Bridge>()
                .set_tool_status("Checking Windows Update".into());
            ui.global::<Bridge>()
                .set_tool_output("Querying the Windows Update agent…".into());
            self.runtime.spawn(async move {
                let result = tokio::task::spawn_blocking(inventory::pending_updates_count).await;
                let _ = weak.upgrade_in_event_loop(move |ui| {
                    controller.tool_running.store(false, Ordering::SeqCst);
                    match result {
                        Ok(Ok(count)) => {
                            ui.global::<Bridge>()
                                .set_update_count(count.to_string().into());
                            ui.global::<Bridge>()
                                .set_tool_status("Windows Update check complete".into());
                            ui.global::<Bridge>().set_tool_output(
                                format!(
                                    "{count} applicable updates are offered by Windows Update."
                                )
                                .into(),
                            );
                        }
                        Ok(Err(error)) => {
                            show_error(&ui, "Windows Update check failed", &error.to_string())
                        }
                        Err(error) => {
                            show_error(&ui, "Windows Update check failed", &error.to_string())
                        }
                    }
                });
            });
            return;
        }
        let (title, program, args): (&str, &str, Vec<&str>) = match index {
            0 => ("System File Checker", "sfc.exe", vec!["/scannow"]),
            1 => (
                "Component store health check",
                "dism.exe",
                vec!["/Online", "/Cleanup-Image", "/CheckHealth"],
            ),
            2 => (
                "Component store scan",
                "dism.exe",
                vec!["/Online", "/Cleanup-Image", "/ScanHealth"],
            ),
            3 => (
                "Component store repair",
                "dism.exe",
                vec!["/Online", "/Cleanup-Image", "/RestoreHealth"],
            ),
            4 => ("Disk check (read-only)", "chkdsk.exe", vec!["C:"]),
            8 => ("DNS cache flush", "ipconfig.exe", vec!["/flushdns"]),
            _ => {
                self.tool_running.store(false, Ordering::SeqCst);
                return;
            }
        };
        if !win::is_admin() {
            self.tool_running.store(false, Ordering::SeqCst);
            show_error(
                ui,
                "Administrator rights required",
                &format!("Restart Skeptical as administrator to run {title}."),
            );
            return;
        }
        let ui_weak = ui.as_weak();
        let controller = Arc::clone(self);
        ui.global::<Bridge>()
            .set_tool_status(format!("{title} running").into());
        ui.global::<Bridge>().set_tool_output("".into());
        std::thread::Builder::new()
            .name("skeptical-tool".into())
            .spawn(move || {
                let mut command = Command::new(program);
                command
                    .args(&args)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                #[cfg(windows)]
                {
                    use std::os::windows::process::CommandExt;
                    command.creation_flags(0x0800_0000);
                }
                let mut lines: Vec<String> = Vec::new();
                let mut success = false;
                match command.spawn() {
                    Ok(mut child) => {
                        if let Some(stdout) = child.stdout.take() {
                            let reader = BufReader::new(stdout);
                            for line in reader.lines().map_while(Result::ok) {
                                let line = line.trim().to_string();
                                if line.is_empty() {
                                    continue;
                                }
                                lines.push(line);
                                if lines.len() > 300 {
                                    lines.remove(0);
                                }
                                if lines.len() % 5 == 0 {
                                    let snapshot = lines.join("\n");
                                    let _ = ui_weak.upgrade_in_event_loop(move |ui| {
                                        ui.global::<Bridge>().set_tool_output(snapshot.into());
                                    });
                                }
                            }
                        }
                        if let Some(stderr) = child.stderr.take() {
                            let reader = BufReader::new(stderr);
                            for line in reader.lines().map_while(Result::ok) {
                                let line = line.trim().to_string();
                                if !line.is_empty() {
                                    lines.push(line);
                                }
                            }
                        }
                        success = child.wait().map(|s| s.success()).unwrap_or(false);
                    }
                    Err(error) => lines.push(format!("Could not start {program}: {error}")),
                }
                let finished = lines.join("\n");
                let summary = format!(
                    "{} — {}",
                    title,
                    if success {
                        "finished successfully"
                    } else {
                        "finished with errors (exit code non-zero or launch failed)"
                    }
                );
                record_activity(ActivityKind::Tool, title, &summary, success);
                controller.tool_running.store(false, Ordering::SeqCst);
                let _ = ui_weak.upgrade_in_event_loop(move |ui| {
                    ui.global::<Bridge>().set_tool_status(summary.into());
                    ui.global::<Bridge>().set_tool_output(finished.into());
                    toast(
                        &ui,
                        if success { "success" } else { "error" },
                        title,
                        if success {
                            "The tool finished. Review its output for details."
                        } else {
                            "The tool reported errors. Review its output above."
                        },
                    );
                });
            })
            .ok();
    }

    // ------------------------------------------------------------------
    // Cleanup
    // ------------------------------------------------------------------

    pub(crate) fn load_cleanup(self: &Arc<Self>, ui: &AppWindow) {
        let controller = Arc::clone(self);
        self.offload(
            ui,
            || Ok(inventory::cleanup_targets()),
            move |ui, list| controller.publish_cleanup(ui, list),
        );
    }

    fn publish_cleanup(&self, ui: &AppWindow, list: Vec<inventory::CleanupTarget>) {
        *self.cleanup_cache.lock().unwrap() = list.clone();
        let selected = self.cleanup_selected.lock().unwrap().clone();
        let rows: Vec<CleanupItem> = list
            .iter()
            .map(|item| CleanupItem {
                id: item.id.clone().into(),
                name: item.name.clone().into(),
                description: item.description.clone().into(),
                size: if item.id == "recycle-bin" {
                    "System".into()
                } else {
                    util::format_bytes(item.bytes).into()
                },
                path: item.path.clone().into(),
                selected: selected.contains(&item.id),
            })
            .collect();
        let total: u64 = list
            .iter()
            .filter(|item| selected.contains(&item.id))
            .map(|i| i.bytes)
            .sum();
        let bridge = ui.global::<Bridge>();
        bridge.set_cleanup(ModelRc::new(VecModel::from(rows)));
        bridge.set_cleanup_total(util::format_bytes(total).into());
        bridge.set_cleanup_selected(selected.len() as i32);
    }

    fn toggle_cleanup(self: &Arc<Self>, ui: &AppWindow, id: String) {
        {
            let mut selected = self.cleanup_selected.lock().unwrap();
            if !selected.remove(&id) {
                selected.insert(id);
            }
        }
        let list = self.cleanup_cache.lock().unwrap().clone();
        self.publish_cleanup(ui, list);
    }

    pub(crate) fn perform_cleanup(self: &Arc<Self>, ui: &AppWindow, ids: Vec<String>) {
        let controller = Arc::clone(self);
        {
            let bridge = ui.global::<Bridge>();
            bridge.set_busy(true);
            bridge.set_busy_text("Removing selected cache files".into());
            bridge.set_busy_progress(0.0);
        }
        self.offload(
            ui,
            move || {
                let mut freed = 0u64;
                let mut failures = 0usize;
                for id in &ids {
                    match inventory::clean_target(id) {
                        Ok(bytes) => freed += bytes,
                        Err(_) => failures += 1,
                    }
                }
                Ok((freed, failures))
            },
            move |ui, (freed, failures)| {
                ui.global::<Bridge>().set_busy(false);
                controller.cleanup_selected.lock().unwrap().clear();
                controller.load_cleanup(ui);
                record_activity(
                    ActivityKind::Tool,
                    "Cache cleanup",
                    &format!(
                        "{} freed, {} targets failed",
                        util::format_bytes(freed),
                        failures
                    ),
                    failures == 0,
                );
                controller.publish_activity(ui);
                if failures == 0 {
                    toast(
                        ui,
                        "success",
                        "Cleanup complete",
                        &format!("{} of cache files were removed.", util::format_bytes(freed)),
                    );
                } else {
                    toast(
                        ui,
                        "warning",
                        "Cleanup partly complete",
                        &format!(
                            "{} freed, {failures} targets could not be cleaned.",
                            util::format_bytes(freed)
                        ),
                    );
                }
            },
        );
    }

    // ------------------------------------------------------------------
    // Backups
    // ------------------------------------------------------------------

    pub(crate) fn load_backups(self: &Arc<Self>, ui: &AppWindow) {
        let controller = Arc::clone(self);
        let engine = Arc::clone(&self.engine);
        self.offload(
            ui,
            move || Ok(engine.backups().list()?),
            move |ui, list| {
                *controller.backups_cache.lock().unwrap() = list.clone();
                let rows: Vec<BackupItem> = list
                    .iter()
                    .enumerate()
                    .map(|(index, item)| {
                        let date = DateTime::parse_from_rfc3339(&item.file.created_at)
                            .map(|d| {
                                d.with_timezone(&Local)
                                    .format("%d %b %Y · %H:%M")
                                    .to_string()
                            })
                            .unwrap_or_else(|_| item.file.created_at.clone());
                        BackupItem {
                            index: index as i32,
                            label: item.file.label.clone().into(),
                            date: date.into(),
                            records: item.file.entries.len() as i32,
                            kind: item.file.kind.clone().into(),
                        }
                    })
                    .collect();
                ui.global::<Bridge>()
                    .set_backups(ModelRc::new(VecModel::from(rows)));
            },
        );
    }

    pub(crate) fn restore_backup(self: &Arc<Self>, ui: &AppWindow, path: PathBuf) {
        let engine = Arc::clone(&self.engine);
        let controller = Arc::clone(self);
        {
            let bridge = ui.global::<Bridge>();
            bridge.set_busy(true);
            bridge.set_busy_text("Restoring backup".into());
        }
        self.offload(
            ui,
            move || engine.restore_backup(&path),
            move |ui, count| {
                ui.global::<Bridge>().set_busy(false);
                record_activity(
                    ActivityKind::Restore,
                    "Backup restored",
                    &format!("{count} values written and verified"),
                    true,
                );
                controller.load_backups(ui);
                controller.publish_activity(ui);
                controller.scan_all(ui, false);
                toast(
                    ui,
                    "success",
                    "Backup restored",
                    &format!("{count} values were restored and verified."),
                );
            },
        );
    }

    pub(crate) fn delete_backup(self: &Arc<Self>, ui: &AppWindow, path: PathBuf) {
        let engine = Arc::clone(&self.engine);
        let controller = Arc::clone(self);
        self.offload(
            ui,
            move || engine.backups().delete(&path),
            move |ui, ()| {
                controller.load_backups(ui);
                toast(
                    ui,
                    "success",
                    "Backup deleted",
                    "The backup file was removed. Live settings did not change.",
                );
            },
        );
    }

    fn export_backup(self: &Arc<Self>, ui: &AppWindow, index: i32) {
        let item = self
            .backups_cache
            .lock()
            .unwrap()
            .get(index.max(0) as usize)
            .cloned();
        let Some(item) = item else { return };
        let Some(destination) = rfd::FileDialog::new()
            .set_file_name(format!("skeptical-backup-{}.json", item.file.id))
            .add_filter("Skeptical backup", &["json"])
            .save_file()
        else {
            return;
        };
        let engine = Arc::clone(&self.engine);
        let display = destination.to_string_lossy().to_string();
        self.offload(
            ui,
            move || engine.backups().export(&item.file, &destination),
            move |ui, ()| toast(ui, "success", "Backup exported", &display),
        );
    }

    fn import_backup(self: &Arc<Self>, ui: &AppWindow) {
        let Some(source) = rfd::FileDialog::new()
            .add_filter("Skeptical backup", &["json"])
            .pick_file()
        else {
            return;
        };
        let engine = Arc::clone(&self.engine);
        let controller = Arc::clone(self);
        self.offload(
            ui,
            move || engine.backups().import(&source),
            move |ui, file| {
                controller.load_backups(ui);
                toast(
                    ui,
                    "success",
                    "Backup imported",
                    &format!("“{}” was validated and added.", file.label),
                );
            },
        );
    }

    // ------------------------------------------------------------------
    // Games
    // ------------------------------------------------------------------

    pub(crate) fn load_games(self: &Arc<Self>, ui: &AppWindow) {
        let controller = Arc::clone(self);
        self.offload(
            ui,
            || Ok(inventory::steam_games()),
            move |ui, list| {
                *controller.games_cache.lock().unwrap() = list.clone();
                let rows: Vec<GameItem> = list
                    .into_iter()
                    .map(|g| GameItem {
                        name: g.name.into(),
                        path: g.path.into(),
                        source: g.source.into(),
                    })
                    .collect();
                ui.global::<Bridge>()
                    .set_games(ModelRc::new(VecModel::from(rows)));
            },
        );
    }

    fn set_game_gpu(self: &Arc<Self>, ui: &AppWindow, index: i32, preference: i32) {
        let game = self
            .games_cache
            .lock()
            .unwrap()
            .get(index.max(0) as usize)
            .cloned();
        let Some(game) = game else { return };
        let Some(exe) = find_game_exe(&game.path) else {
            show_error(ui, "Executable not found", "Skeptical could not find the game's main executable. Use Windows graphics settings instead.");
            return;
        };
        let exe_key = exe.to_string_lossy().to_string();
        let value = preference.clamp(0, 2);
        let result = (|| -> anyhow::Result<()> {
            if value == 0 {
                use winreg::enums::{HKEY_CURRENT_USER, KEY_SET_VALUE};
                let hkcu = winreg::RegKey::predef(HKEY_CURRENT_USER);
                let key = hkcu.open_subkey_with_flags(
                    r"Software\Microsoft\DirectX\UserGpuPreferences",
                    KEY_SET_VALUE,
                )?;
                let _ = key.delete_value(&exe_key);
            } else {
                win::set_gpu_preference(&exe_key, value as u32)?;
            }
            Ok(())
        })();
        match result {
            Ok(()) => {
                record_activity(
                    ActivityKind::Tool,
                    "Graphics preference set",
                    &format!(
                        "{}: {}",
                        game.name,
                        match value {
                            1 => "power saving",
                            2 => "high performance",
                            _ => "automatic",
                        }
                    ),
                    true,
                );
                toast(
                    ui,
                    "success",
                    "Graphics preference saved",
                    &format!(
                        "{} now uses {}. Restart the game to apply it.",
                        game.name,
                        match value {
                            1 => "power saving",
                            2 => "high performance",
                            _ => "the automatic choice",
                        }
                    ),
                );
            }
            Err(error) => show_error(ui, "Graphics preference failed", &error.to_string()),
        }
    }

    fn run_managed<D>(self: &Arc<Self>, ui: &AppWindow, tweak: Tweak, label: &'static str, done: D)
    where
        D: FnOnce(&Arc<Self>, &AppWindow) + Send + 'static,
    {
        if needs_admin(&tweak.action) && !win::is_admin() {
            show_error(
                ui,
                "Administrator rights required",
                "Restart Skeptical as administrator to change system services and tasks.",
            );
            return;
        }
        let weak = ui.as_weak();
        let controller = Arc::clone(self);
        let engine = Arc::clone(&self.engine);
        let id = tweak.id.clone();
        ui.global::<Bridge>().set_busy(true);
        ui.global::<Bridge>()
            .set_busy_text(format!("{label}…").into());
        self.runtime.spawn(async move {
            let result = tokio::task::spawn_blocking(move || {
                let outcome = engine.apply(&tweak);
                (outcome, engine.status(&tweak), tweak)
            })
            .await;
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.global::<Bridge>().set_busy(false);
                match result {
                    Ok((outcome, status, tweak)) => {
                        controller.statuses.lock().unwrap().insert(id, status);
                        controller.publish_library(&ui);
                        controller.publish_nav_badges(&ui);
                        done(&controller, &ui);
                        record_activity(
                            if outcome.success {
                                ActivityKind::Applied
                            } else {
                                ActivityKind::Error
                            },
                            label,
                            &format!("{}: {}", tweak.name, outcome.message),
                            outcome.success,
                        );
                        controller.publish_activity(&ui);
                        if outcome.success {
                            toast(&ui, "success", label, &outcome.message);
                        } else {
                            show_error(&ui, label, &outcome.message);
                        }
                    }
                    Err(error) => show_error(&ui, label, &error.to_string()),
                }
            });
        });
    }
}

/// Find the largest likely game executable without scanning the whole drive.
fn find_game_exe(path: &str) -> Option<PathBuf> {
    let root = PathBuf::from(path);
    if root.is_file() {
        return Some(root);
    }
    if !root.is_dir() {
        return None;
    }
    let mut best: Option<(u64, PathBuf)> = None;
    let mut stack = vec![(root, 0u32)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > 2 {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let entry_path = entry.path();
            if entry_path.is_dir() && depth < 2 {
                stack.push((entry_path, depth + 1));
                continue;
            }
            let name = entry_path
                .file_name()
                .map(|n| n.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            if !name.ends_with(".exe")
                || [
                    "unins", "setup", "redist", "vcredist", "crash", "dxsetup", "launcher",
                ]
                .iter()
                .any(|skip| name.contains(skip))
            {
                continue;
            }
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            if best.as_ref().map(|(s, _)| size > *s).unwrap_or(true) {
                best = Some((size, entry_path));
            }
        }
    }
    best.map(|(_, p)| p)
}
