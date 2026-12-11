//! Application controller: authentication, catalogue state, monitoring and all
//! UI callbacks. Long work always runs off the UI thread.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::{DateTime, Local, Utc};
use skeptical_core::backup::manager::{activities, record_activity, ActivityKind, BackupSummary};
use skeptical_core::catalogue::{all as catalogue, stats as catalogue_stats};
use skeptical_core::engine::{needs_admin, Engine, TweakStatus};
use skeptical_core::model::Category;
use skeptical_core::model::{Action, Hive, RegValue, Restart, Risk, ServiceStart, Tweak};
use skeptical_core::platform::{inventory, win};
use skeptical_core::system::hardware::{self, HardwareInfo};
use skeptical_core::system::monitoring::{chart_area_path, chart_path, Monitor, Sample};
use skeptical_core::util;
use slint::{ModelRc, VecModel};

use crate::auth::client::AuthError;
use crate::auth::session::{self, StoredSession};
use crate::auth::{AuthClient, SessionInfo};
use crate::config::{self, Settings};
use crate::*;

pub const PAGES: i32 = 21;

#[derive(Clone)]
pub(crate) enum Pending {
    Apply(Vec<String>),
    Revert(Vec<String>),
    ServiceChange {
        service: String,
        display: String,
        start: ServiceStart,
    },
    ToggleTask {
        path: String,
        name: String,
        enabled: bool,
    },
    RemoveAppx {
        package: String,
        name: String,
    },
    UninstallApp {
        command: String,
        name: String,
    },
    RestoreBackup(PathBuf),
    DeleteBackup(PathBuf),
    DeleteAccount,
    RestorePoint,
    RestartExplorer,
    Cleanup(Vec<String>),
}

pub(crate) struct Controller {
    pub(crate) engine: Arc<Engine>,
    pub(crate) auth: AuthClient,
    pub(crate) runtime: tokio::runtime::Runtime,
    pub(crate) session: Mutex<Option<StoredSession>>,
    pub(crate) settings: Mutex<Settings>,
    pub(crate) statuses: Mutex<HashMap<String, TweakStatus>>,
    pub(crate) selected: Mutex<HashSet<String>>,
    pub(crate) visible: Mutex<Vec<String>>,
    pub(crate) pending: Mutex<Option<Pending>>,
    pub(crate) services_cache: Mutex<Vec<inventory::ServiceInfo>>,
    pub(crate) startup_cache: Mutex<Vec<inventory::StartupEntry>>,
    pub(crate) tasks_cache: Mutex<Vec<inventory::TaskInfo>>,
    pub(crate) appx_cache: Mutex<Vec<inventory::AppxPackage>>,
    pub(crate) apps_cache: Mutex<Vec<inventory::InstalledApp>>,
    pub(crate) games_cache: Mutex<Vec<inventory::GameInfo>>,
    pub(crate) cleanup_cache: Mutex<Vec<inventory::CleanupTarget>>,
    pub(crate) cleanup_selected: Mutex<HashSet<String>>,
    pub(crate) backups_cache: Mutex<Vec<BackupSummary>>,
    pub(crate) hardware: Mutex<Option<HardwareInfo>>,
    pub(crate) last_sample: Mutex<Option<Sample>>,
    pub(crate) monitor_gpu: Arc<AtomicBool>,
    pub(crate) monitor_processes: Arc<AtomicBool>,
    pub(crate) tool_running: AtomicBool,
    loaded: AtomicBool,
    monitor_started: AtomicBool,
    pub(crate) scanning: Arc<AtomicBool>,
}

macro_rules! ctx {
    ($this:expr, $ui:expr) => {{
        (Arc::clone($this), $ui.as_weak())
    }};
}

impl Controller {
    pub fn new() -> Result<Arc<Self>> {
        let mut settings = config::load();
        if settings.backup_location.is_empty() {
            settings.backup_location = config::default_backup_location();
        }
        settings.start_with_windows = config::is_start_with_windows();
        let stored = match session::load() {
            Ok(value) => value.filter(|s| !s.is_expired()),
            Err(error) => {
                tracing::warn!("stored session could not be read: {error}");
                session::clear();
                None
            }
        };
        let engine = Engine::new(catalogue().to_vec()).context("initialise optimisation engine")?;
        let auth = AuthClient::new().context("initialise authentication client")?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .context("build async runtime")?;
        Ok(Arc::new(Self {
            engine: Arc::new(engine),
            auth,
            runtime,
            session: Mutex::new(stored),
            settings: Mutex::new(settings),
            statuses: Mutex::new(HashMap::new()),
            selected: Mutex::new(HashSet::new()),
            visible: Mutex::new(Vec::new()),
            pending: Mutex::new(None),
            services_cache: Mutex::new(Vec::new()),
            startup_cache: Mutex::new(Vec::new()),
            tasks_cache: Mutex::new(Vec::new()),
            appx_cache: Mutex::new(Vec::new()),
            apps_cache: Mutex::new(Vec::new()),
            games_cache: Mutex::new(Vec::new()),
            cleanup_cache: Mutex::new(Vec::new()),
            cleanup_selected: Mutex::new(HashSet::new()),
            backups_cache: Mutex::new(Vec::new()),
            hardware: Mutex::new(None),
            last_sample: Mutex::new(None),
            monitor_gpu: Arc::new(AtomicBool::new(false)),
            monitor_processes: Arc::new(AtomicBool::new(false)),
            tool_running: AtomicBool::new(false),
            loaded: AtomicBool::new(false),
            monitor_started: AtomicBool::new(false),
            scanning: Arc::new(AtomicBool::new(false)),
        }))
    }

    pub fn attach(self: &Arc<Self>, ui: &AppWindow) {
        let bridge = ui.global::<Bridge>();
        bridge.set_nav_items(ModelRc::new(VecModel::from(self.nav_items())));
        bridge.set_app_version(env!("CARGO_PKG_VERSION").into());
        bridge.set_build_info(
            format!(
                "v{}  ·  {}  ·  Windows build {}",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::ARCH,
                skeptical_core::platform::windows_build()
            )
            .into(),
        );
        bridge.set_backup_location(self.settings.lock().unwrap().backup_location.clone().into());
        bridge.set_animations_enabled(self.settings.lock().unwrap().animations);
        bridge.set_notifications_enabled(self.settings.lock().unwrap().notifications);
        bridge.set_start_with_windows(self.settings.lock().unwrap().start_with_windows);
        bridge.set_is_admin(win::is_admin());
        bridge.set_auth_tls(self.auth.base_url().starts_with("https://"));
        bridge.set_log_path(
            util::logs_dir()
                .unwrap_or_default()
                .to_string_lossy()
                .to_string()
                .into(),
        );

        self.wire_callbacks(ui);
        self.start_monitor(ui);
        self.refresh_hardware(ui, false);
        self.publish_activity(ui);

        if let Some(stored) = self.session.lock().unwrap().clone() {
            self.show_workspace(ui, &stored.email, &stored.user_id, stored.expires_at);
            self.validate_stored_session(ui, stored);
        } else {
            self.show_login(ui);
        }
    }

    // ------------------------------------------------------------------
    // Authentication
    // ------------------------------------------------------------------

    fn show_login(&self, ui: &AppWindow) {
        let bridge = ui.global::<Bridge>();
        bridge.set_screen("login".into());
        bridge.set_auth_busy(false);
        bridge.set_password("".into());
        bridge.set_confirm_password("".into());
        bridge.set_reset_token("".into());
        bridge.set_auth_info("".into());
        bridge.set_busy(false);
        bridge.set_modal_visible(false);
        bridge.set_detail_visible(false);
        self.loaded.store(false, Ordering::SeqCst);
    }

    fn show_workspace(
        self: &Arc<Self>,
        ui: &AppWindow,
        email: &str,
        user_id: &str,
        expires_at: DateTime<Utc>,
    ) {
        let bridge = ui.global::<Bridge>();
        bridge.set_screen("app".into());
        bridge.set_account_email(email.into());
        bridge.set_account_id(user_id.into());
        bridge.set_session_expires(
            expires_at
                .with_timezone(&Local)
                .format("%d %b %Y, %H:%M")
                .to_string()
                .into(),
        );
        bridge.set_auth_online(true);
        bridge.set_auth_error("".into());
        bridge.set_auth_info("".into());
        bridge.set_auth_busy(false);
        let last = self.settings.lock().unwrap().last_page.clamp(0, PAGES - 1);
        bridge.set_page(last);
        self.apply_monitor_flags(last);
        self.publish_library(ui);
        self.publish_recommendations(ui);
        self.publish_nav_badges(ui);
        if !self.loaded.swap(true, Ordering::SeqCst) {
            self.start_initial_load(ui);
        } else {
            self.publish_current_page(ui);
        }
        // Run the per-page loaders for a restored page as well; otherwise a
        // relaunch on Services/Debloat/Monitoring shows an empty list until
        // the user navigates away and back.
        self.on_navigate(ui, last);
    }

    fn validate_stored_session(self: &Arc<Self>, ui: &AppWindow, stored: StoredSession) {
        let weak = ui.as_weak();
        let client = self.auth.clone();
        let controller = Arc::clone(self);
        let token = stored.token.clone();
        self.runtime.spawn(async move {
            let result = client.validate_session(&token).await;
            let _ = weak.upgrade_in_event_loop(move |ui| match result {
                Ok(info) => {
                    if let Some(session) = controller.session.lock().unwrap().as_mut() {
                        session.email = info.email.clone();
                        session.user_id = info.user_id.clone();
                        session.expires_at = info.expires_at;
                        let _ = session::save(session);
                    }
                    let bridge = ui.global::<Bridge>();
                    bridge.set_account_email(info.email.into());
                    bridge.set_account_id(info.user_id.into());
                    bridge.set_session_expires(
                        info.expires_at
                            .with_timezone(&Local)
                            .format("%d %b %Y, %H:%M")
                            .to_string()
                            .into(),
                    );
                    bridge.set_auth_online(true);
                }
                Err(AuthError::Unauthorized(message)) => {
                    controller.session.lock().unwrap().take();
                    session::clear();
                    controller.show_login(&ui);
                    ui.global::<Bridge>().set_auth_error(message.into());
                }
                Err(AuthError::Network(_)) | Err(AuthError::Service(_)) => {
                    ui.global::<Bridge>().set_auth_online(false);
                    toast(
                        &ui,
                        "warning",
                        "Working offline",
                        "Your account service could not confirm this session. Local tools still work.",
                    );
                }
                Err(AuthError::RateLimited) => {}
            });
        });
    }

    fn finish_login(
        self: &Arc<Self>,
        ui: &AppWindow,
        result: Result<(SessionInfo, String), AuthError>,
    ) {
        let bridge = ui.global::<Bridge>();
        match result {
            Ok((info, token)) => {
                let stored = StoredSession {
                    token,
                    email: info.email.clone(),
                    user_id: info.user_id.clone(),
                    expires_at: info.expires_at,
                    base_url: self.auth.base_url().to_string(),
                };
                if let Err(error) = session::save(&stored) {
                    tracing::warn!("session could not be stored securely: {error}");
                }
                *self.session.lock().unwrap() = Some(stored);
                bridge.set_auth_busy(false);
                bridge.set_password("".into());
                bridge.set_confirm_password("".into());
                bridge.set_auth_mode(0);
                record_activity(
                    ActivityKind::Auth,
                    "Signed in",
                    &format!("Account {}", info.email),
                    true,
                );
                self.show_workspace(ui, &info.email, &info.user_id, info.expires_at);
                toast(ui, "success", "Welcome back", "Your workspace is ready.");
            }
            Err(error) => {
                bridge.set_auth_busy(false);
                bridge.set_auth_error(error.to_string().into());
            }
        }
    }

    fn start_initial_load(self: &Arc<Self>, ui: &AppWindow) {
        let controller = Arc::clone(self);
        let weak = ui.as_weak();
        ui.global::<Bridge>().set_scanning(true);
        self.runtime.spawn(async move {
            let engine = Arc::clone(&controller.engine);
            let result = tokio::task::spawn_blocking(move || engine.status_all()).await;
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.global::<Bridge>().set_scanning(false);
                match result {
                    Ok(statuses) => {
                        let map: HashMap<String, TweakStatus> = statuses.into_iter().collect();
                        *controller.statuses.lock().unwrap() = map;
                        controller.publish_library(&ui);
                        controller.publish_recommendations(&ui);
                        controller.publish_current_page(&ui);
                        controller.publish_nav_badges(&ui);
                        controller.publish_detail_if_open(&ui);
                    }
                    Err(error) => show_error(&ui, "System scan failed", &error.to_string()),
                }
            });
        });
    }

    // ------------------------------------------------------------------
    // Catalogue models
    // ------------------------------------------------------------------

    pub(crate) fn row(&self, tweak: &Tweak) -> TweakRow {
        let status = self.statuses.lock().unwrap().get(&tweak.id).cloned();
        let favourite = self
            .settings
            .lock()
            .unwrap()
            .favourite_tweaks
            .contains(&tweak.id);
        let selected = self.selected.lock().unwrap().contains(&tweak.id);
        let (applied, state) = match &status {
            Some(status) => (
                status.applied.unwrap_or(false),
                status
                    .error
                    .clone()
                    .unwrap_or_else(|| status.detail.clone()),
            ),
            None => (false, "Not checked yet".to_string()),
        };
        TweakRow {
            id: tweak.id.clone().into(),
            name: tweak.name.clone().into(),
            summary: tweak.summary.clone().into(),
            benefit: tweak.benefit.clone().into(),
            category: tweak.category.label().into(),
            risk: tweak.risk.label().into(),
            risk_level: match tweak.risk {
                Risk::Low => 0,
                Risk::Medium => 1,
                Risk::High => 2,
            },
            state: state.into(),
            restart: tweak.restart.label().into(),
            applied,
            selected,
            favourite,
            compatible: tweak.compatibility(self.engine.build()),
            admin: needs_admin(&tweak.action),
        }
    }

    fn filtered_rows(
        &self,
        search: &str,
        category: i32,
        risk: i32,
        status: i32,
        sort: i32,
        favourites_only: bool,
    ) -> Vec<TweakRow> {
        let favourites = self.settings.lock().unwrap().favourite_tweaks.clone();
        let statuses = self.statuses.lock().unwrap().clone();
        let chosen = if (0..Category::ALL.len() as i32).contains(&category) {
            Some(Category::ALL[category as usize])
        } else {
            None
        };
        let mut rows: Vec<&Tweak> = catalogue()
            .iter()
            .filter(|tweak| chosen.map(|c| tweak.category == c).unwrap_or(true))
            .filter(|tweak| match risk {
                0 => tweak.risk == Risk::Low,
                1 => tweak.risk == Risk::Medium,
                2 => tweak.risk == Risk::High,
                _ => true,
            })
            .filter(|tweak| {
                search.trim().is_empty() || skeptical_core::catalogue::matches(tweak, search)
            })
            .filter(|tweak| !favourites_only || favourites.contains(&tweak.id))
            .filter(|tweak| {
                let applied = statuses
                    .get(&tweak.id)
                    .and_then(|s| s.applied)
                    .unwrap_or(false);
                match status {
                    1 => applied,
                    2 => !applied,
                    _ => true,
                }
            })
            .collect();
        let is_applied = |id: &str| statuses.get(id).and_then(|s| s.applied).unwrap_or(false);
        match sort {
            1 => rows.sort_by(|a, b| {
                a.category
                    .cmp(&b.category)
                    .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            }),
            2 => rows.sort_by(|a, b| {
                b.risk
                    .cmp(&a.risk)
                    .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            }),
            3 => rows.sort_by(|a, b| {
                is_applied(&b.id)
                    .cmp(&is_applied(&a.id))
                    .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            }),
            _ => rows.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase())),
        }
        rows.into_iter().map(|t| self.row(t)).collect()
    }

    pub(crate) fn publish_library(&self, ui: &AppWindow) {
        let bridge = ui.global::<Bridge>();
        let rows = self.filtered_rows(
            bridge.get_search().as_str(),
            bridge.get_category_filter(),
            bridge.get_risk_filter(),
            bridge.get_status_filter(),
            bridge.get_sort_mode(),
            bridge.get_favourite_filter(),
        );
        *self.visible.lock().unwrap() = rows.iter().map(|r| r.id.to_string()).collect();
        let selected = self.selected.lock().unwrap().len();
        bridge.set_shown_count(rows.len() as i32);
        bridge.set_selected_count(selected as i32);
        bridge.set_tweaks(ModelRc::new(VecModel::from(rows)));
        let stats = catalogue_stats();
        bridge.set_total_tweaks(stats.total as i32);
        bridge.set_registry_tweaks(stats.registry as i32);
        let applied = self
            .statuses
            .lock()
            .unwrap()
            .values()
            .filter(|s| s.applied == Some(true))
            .count();
        bridge.set_applied_tweaks(applied as i32);
    }

    pub(crate) fn publish_recommendations(&self, ui: &AppWindow) {
        let statuses = self.statuses.lock().unwrap().clone();
        let rows: Vec<TweakRow> = skeptical_core::catalogue::recommended_ids()
            .iter()
            .filter_map(|id| catalogue().iter().find(|t| &t.id == id))
            .filter(|tweak| {
                !statuses
                    .get(&tweak.id)
                    .and_then(|s| s.applied)
                    .unwrap_or(false)
            })
            .map(|tweak| self.row(tweak))
            .collect();
        let bridge = ui.global::<Bridge>();
        bridge.set_scan_count(rows.len() as i32);
        bridge.set_recommendations(ModelRc::new(VecModel::from(rows)));
    }

    pub(crate) fn publish_category(&self, ui: &AppWindow, page: i32) {
        let Some(category) = page_category(page) else {
            return;
        };
        let rows: Vec<TweakRow> = catalogue()
            .iter()
            .filter(|t| t.category == category)
            .map(|t| self.row(t))
            .collect();
        ui.global::<Bridge>()
            .set_category_tweaks(ModelRc::new(VecModel::from(rows)));
    }

    fn publish_current_page(&self, ui: &AppWindow) {
        let page = ui.global::<Bridge>().get_page();
        self.publish_category(ui, page);
        match page {
            0 => self.publish_dashboard(ui),
            1 => self.publish_recommendations(ui),
            2 => self.publish_library(ui),
            _ => {}
        }
    }

    pub(crate) fn publish_nav_badges(&self, ui: &AppWindow) {
        let mut items = self.nav_items();
        let applied = self
            .statuses
            .lock()
            .unwrap()
            .values()
            .filter(|s| s.applied == Some(true))
            .count();
        if let Some(item) = items.get_mut(2) {
            item.badge = applied.to_string().into();
        }
        if let Some(item) = items.get_mut(1) {
            item.badge = skeptical_core::catalogue::recommended_ids()
                .len()
                .to_string()
                .into();
        }
        ui.global::<Bridge>()
            .set_nav_items(ModelRc::new(VecModel::from(items)));
    }

    fn nav_items(&self) -> Vec<NavEntry> {
        [
            ("Dashboard", 0),
            ("Quick Optimisation", 1),
            ("Tweaks Library", 2),
            ("Gaming Optimisation", 3),
            ("CPU Optimisation", 4),
            ("GPU Optimisation", 5),
            ("RAM Optimisation", 6),
            ("Storage Optimisation", 7),
            ("Network Optimisation", 8),
            ("Windows Optimisation", 9),
            ("Privacy", 10),
            ("Debloat", 11),
            ("Services", 12),
            ("Startup Manager", 13),
            ("Power Plans", 14),
            ("System Tools", 15),
            ("Cleanup", 16),
            ("Drivers & Devices", 17),
            ("Backups & Restore", 18),
            ("System Monitoring", 19),
            ("Settings", 20),
        ]
        .iter()
        .map(|(label, icon)| NavEntry {
            label: (*label).into(),
            icon: *icon,
            badge: "".into(),
        })
        .collect()
    }

    pub(crate) fn publish_detail_if_open(&self, ui: &AppWindow) {
        let bridge = ui.global::<Bridge>();
        if bridge.get_detail_visible() {
            let id = bridge.get_detail_id().to_string();
            self.show_detail(ui, &id);
        }
    }

    fn show_detail(&self, ui: &AppWindow, id: &str) {
        let Some(tweak) = catalogue().iter().find(|t| t.id == id) else {
            ui.global::<Bridge>().set_detail_visible(false);
            return;
        };
        let status = self.statuses.lock().unwrap().get(id).cloned();
        let bridge = ui.global::<Bridge>();
        bridge.set_detail_id(tweak.id.clone().into());
        bridge.set_detail_name(tweak.name.clone().into());
        bridge.set_detail_summary(tweak.summary.clone().into());
        bridge.set_detail_explanation(tweak.explanation.clone().into());
        bridge.set_detail_benefit(tweak.benefit.clone().into());
        bridge.set_detail_category(tweak.category.label().into());
        bridge.set_detail_risk(tweak.risk.label().into());
        bridge.set_detail_risk_level(match tweak.risk {
            Risk::Low => 0,
            Risk::Medium => 1,
            Risk::High => 2,
        });
        bridge.set_detail_restart(tweak.restart.label().into());
        bridge.set_detail_state(
            status
                .as_ref()
                .map(|s| s.error.clone().unwrap_or_else(|| s.detail.clone()))
                .unwrap_or_else(|| "Not checked yet".into())
                .into(),
        );
        bridge.set_detail_target(skeptical_core::catalogue::entry::location(tweak).into());
        bridge.set_detail_kind(tweak.action.kind_key().into());
        bridge.set_detail_applied(status.and_then(|s| s.applied).unwrap_or(false));
        bridge.set_detail_compatible(tweak.compatibility(self.engine.build()));
        bridge.set_detail_admin(needs_admin(&tweak.action));
        bridge.set_detail_favourite(
            self.settings
                .lock()
                .unwrap()
                .favourite_tweaks
                .contains(&tweak.id),
        );
        bridge.set_detail_visible(true);
    }

    // ------------------------------------------------------------------
    // Dashboard, activity and monitoring
    // ------------------------------------------------------------------

    pub(crate) fn publish_activity(&self, ui: &AppWindow) {
        let rows: Vec<ActivityItem> = activities()
            .into_iter()
            .take(14)
            .map(|activity| {
                let time = DateTime::parse_from_rfc3339(&activity.at)
                    .map(|date| {
                        date.with_timezone(&Local)
                            .format("%d %b · %H:%M")
                            .to_string()
                    })
                    .unwrap_or_else(|_| activity.at.clone());
                ActivityItem {
                    title: activity.title.into(),
                    detail: activity.detail.into(),
                    time: time.into(),
                    kind: activity.kind.key().into(),
                    success: activity.success,
                }
            })
            .collect();
        ui.global::<Bridge>()
            .set_activity(ModelRc::new(VecModel::from(rows)));
    }

    fn publish_dashboard(&self, ui: &AppWindow) {
        self.publish_activity(ui);
        let hardware = self.hardware.lock().unwrap().clone();
        if let Some(hardware) = hardware {
            self.publish_hardware(ui, &hardware);
        }
        let sample = self.last_sample.lock().unwrap().clone();
        if let Some(sample) = sample {
            publish_live(ui, &sample);
        }
        self.publish_nav_badges(ui);
    }

    pub(crate) fn publish_hardware(&self, ui: &AppWindow, hardware: &HardwareInfo) {
        let bridge = ui.global::<Bridge>();
        bridge.set_cpu_name(hardware.cpu.clone().into());
        bridge.set_gpu_name(
            hardware
                .gpus
                .first()
                .map(|g| g.name.clone())
                .unwrap_or_else(|| "Not reported".into())
                .into(),
        );
        bridge.set_gpu_driver(
            hardware
                .gpus
                .first()
                .map(|g| g.driver_version.clone())
                .unwrap_or_default()
                .into(),
        );
        bridge.set_gpu_memory(
            hardware
                .gpus
                .first()
                .and_then(|g| g.memory_bytes)
                .map(util::format_bytes)
                .unwrap_or_else(|| "Not reported".into())
                .into(),
        );
        bridge.set_ram_text(
            format!(
                "{} GB · {} modules",
                (hardware.ram_total as f64 / 1024f64.powi(3)).round() as u64,
                hardware.ram_modules.len()
            )
            .into(),
        );
        bridge.set_board_name(hardware.motherboard.clone().into());
        bridge.set_windows_name(
            format!("{} {}", hardware.windows_product, hardware.windows_edition)
                .trim()
                .to_string()
                .into(),
        );
        bridge.set_windows_build(
            format!(
                "Version {} · Build {}.{}",
                hardware.windows_version, hardware.windows_build, hardware.windows_ubr
            )
            .into(),
        );
        bridge.set_storage_summary(
            hardware
                .drives
                .iter()
                .map(|d| format!("{}:", d.letter.trim_end_matches(':')))
                .collect::<Vec<_>>()
                .join(" · ")
                .into(),
        );
        bridge.set_power_plan(hardware.power_plan.clone().into());
        bridge.set_uptime_text(format_uptime(hardware.uptime_seconds).into());
        bridge.set_hostname(hardware.hostname.clone().into());
        bridge.set_boot_state(
            if hardware.reboot_required {
                "Restart pending"
            } else {
                "No restart pending"
            }
            .into(),
        );
        bridge.set_reboot_state(
            if hardware.reboot_required {
                "Restart pending"
            } else {
                "Up to date"
            }
            .into(),
        );
        bridge.set_secure_boot(hardware.secure_boot.clone().into());
        bridge.set_virtualization(
            match hardware.virt_enabled {
                Some(true) => "Enabled",
                Some(false) => "Disabled",
                None => "Not reported",
            }
            .into(),
        );
        let modules: Vec<MemoryModule> = hardware
            .ram_modules
            .iter()
            .map(|m| MemoryModule {
                slot: m.slot.clone().into(),
                size: util::format_bytes(m.size).into(),
                speed: m
                    .speed_mhz
                    .map(|s| format!("{s} MT/s"))
                    .unwrap_or_else(|| "Unknown".into())
                    .into(),
                maker: format!("{} {}", m.manufacturer, m.part_number)
                    .trim()
                    .to_string()
                    .into(),
            })
            .collect();
        bridge.set_modules(ModelRc::new(VecModel::from(modules)));

        let drives: Vec<DriveCard> = hardware
            .drives
            .iter()
            .map(|d| {
                let used = d.total.saturating_sub(d.free);
                DriveCard {
                    letter: format!("{}", d.letter.trim_end_matches(':')).into(),
                    label: d.label.clone().into(),
                    total: util::format_bytes(d.total).into(),
                    free: util::format_bytes(d.free).into(),
                    percent: if d.total > 0 {
                        used as f32 / d.total as f32
                    } else {
                        0.0
                    },
                    filesystem: d.filesystem.clone().into(),
                    trim: d.trim.clone().into(),
                    ssd: d.is_ssd,
                }
            })
            .collect();
        bridge.set_drives(ModelRc::new(VecModel::from(drives)));

        let hw_scheduling = skeptical_core::platform::registry::read_dword(
            Hive::LocalMachine,
            r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers",
            "HwSchMode",
        )
        .ok()
        .flatten();
        bridge.set_hw_scheduling(
            match hw_scheduling {
                Some(2) => "Hardware GPU scheduling on",
                Some(1) => "Hardware GPU scheduling off",
                _ => "Not configured",
            }
            .into(),
        );

        bridge.set_pagefile_text(
            match skeptical_core::platform::registry::read(
                Hive::LocalMachine,
                r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management",
                "PagingFiles",
            )
            .ok()
            .flatten()
            {
                Some(RegValue::MultiString(items)) if !items.is_empty() => items.join(" · "),
                Some(value) => value.describe(),
                None => "Windows manages the page file".into(),
            }
            .into(),
        );

        let stats = vec![
            StatCard {
                label: "PROCESSOR".into(),
                value: hardware.cpu.clone().into(),
                sub: format!(
                    "{} cores · {} threads",
                    hardware.cpu_cores, hardware.cpu_threads
                )
                .into(),
                icon: 4,
                accent: slint::Color::from_rgb_u8(168, 85, 247),
            },
            StatCard {
                label: "GRAPHICS".into(),
                value: hardware
                    .gpus
                    .first()
                    .map(|g| g.name.clone())
                    .unwrap_or_else(|| "Not reported".into())
                    .into(),
                sub: format!(
                    "Driver {}",
                    hardware
                        .gpus
                        .first()
                        .map(|g| g.driver_version.clone())
                        .unwrap_or_default()
                )
                .into(),
                icon: 5,
                accent: slint::Color::from_rgb_u8(192, 132, 252),
            },
            StatCard {
                label: "MEMORY".into(),
                value: format!(
                    "{} GB",
                    (hardware.ram_total as f64 / 1024f64.powi(3)).round() as u64
                )
                .into(),
                sub: hardware
                    .ram_modules
                    .iter()
                    .filter_map(|m| m.speed_mhz)
                    .max()
                    .map(|s| format!("{s} MT/s"))
                    .unwrap_or_else(|| "Speed not reported".into())
                    .into(),
                icon: 6,
                accent: slint::Color::from_rgb_u8(69, 214, 154),
            },
            StatCard {
                label: "WINDOWS".into(),
                value: format!("{} {}", hardware.windows_product, hardware.windows_edition)
                    .trim()
                    .into(),
                sub: format!("Build {}.{}", hardware.windows_build, hardware.windows_ubr).into(),
                icon: 9,
                accent: slint::Color::from_rgb_u8(242, 184, 92),
            },
        ];
        bridge.set_hardware_stats(ModelRc::new(VecModel::from(stats)));
    }

    pub(crate) fn refresh_hardware(self: &Arc<Self>, ui: &AppWindow, notify: bool) {
        let weak = ui.as_weak();
        let controller = Arc::clone(self);
        self.runtime.spawn(async move {
            let result = tokio::task::spawn_blocking(hardware::collect).await;
            if let Ok(hardware) = result {
                *controller.hardware.lock().unwrap() = Some(hardware.clone());
                let _ = weak.upgrade_in_event_loop(move |ui| {
                    controller.publish_hardware(&ui, &hardware);
                    if notify {
                        toast(
                            &ui,
                            "success",
                            "System information refreshed",
                            "Hardware and Windows details are current.",
                        );
                    }
                });
            }
        });
    }

    fn apply_monitor_flags(&self, page: i32) {
        self.monitor_gpu
            .store(matches!(page, 0 | 5 | 19), Ordering::Relaxed);
        self.monitor_processes.store(page == 19, Ordering::Relaxed);
    }

    fn start_monitor(self: &Arc<Self>, ui: &AppWindow) {
        if self.monitor_started.swap(true, Ordering::SeqCst) {
            return;
        }
        let weak = ui.as_weak();
        let gpu_flag = Arc::clone(&self.monitor_gpu);
        let proc_flag = Arc::clone(&self.monitor_processes);
        let controller = Arc::clone(self);
        std::thread::Builder::new()
            .name("skeptical-monitor".into())
            .spawn(move || {
                let Some(mut monitor) = Monitor::new() else {
                    return;
                };
                let mut tick = 0u64;
                loop {
                    std::thread::sleep(Duration::from_secs(1));
                    tick = tick.wrapping_add(1);
                    let gpu = if gpu_flag.load(Ordering::Relaxed) && tick % 2 == 0 {
                        inventory::gpu_utilisation().map(|v| v as f32)
                    } else {
                        None
                    };
                    let sample = monitor.tick(gpu);
                    let processes = if proc_flag.load(Ordering::Relaxed) && tick % 4 == 0 {
                        Some(
                            monitor
                                .processes()
                                .into_iter()
                                .map(|p| ProcessItem {
                                    name: p.name.into(),
                                    pid: p.pid as i32,
                                    cpu: format!("{:.1}%", p.cpu).into(),
                                    memory: util::format_bytes(p.memory).into(),
                                })
                                .collect::<Vec<_>>(),
                        )
                    } else {
                        None
                    };
                    *controller.last_sample.lock().unwrap() = Some(sample.clone());
                    let cpu_line = chart_path(&monitor.cpu_history, 1000.0, 100.0);
                    let cpu_area = chart_area_path(&monitor.cpu_history, 1000.0, 100.0);
                    let ram_line = chart_path(&monitor.ram_history, 1000.0, 100.0);
                    let ram_area = chart_area_path(&monitor.ram_history, 1000.0, 100.0);
                    let gpu_line = chart_path(&monitor.gpu_history, 1000.0, 100.0);
                    let gpu_area = chart_area_path(&monitor.gpu_history, 1000.0, 100.0);
                    let disk_line = chart_path(&monitor.disk_history, 1000.0, 100.0);
                    let disk_area = chart_area_path(&monitor.disk_history, 1000.0, 100.0);
                    let net_line = chart_path(&monitor.net_history, 1000.0, 100.0);
                    let net_area = chart_area_path(&monitor.net_history, 1000.0, 100.0);
                    let _ = weak.upgrade_in_event_loop(move |ui| {
                        let bridge = ui.global::<Bridge>();
                        publish_live(&ui, &sample);
                        bridge.set_cpu_chart(cpu_line.into());
                        bridge.set_cpu_area(cpu_area.into());
                        bridge.set_ram_chart(ram_line.into());
                        bridge.set_ram_area(ram_area.into());
                        bridge.set_gpu_chart(gpu_line.into());
                        bridge.set_gpu_area(gpu_area.into());
                        bridge.set_disk_chart(disk_line.into());
                        bridge.set_disk_area(disk_area.into());
                        bridge.set_net_chart(net_line.into());
                        bridge.set_net_area(net_area.into());
                        if let Some(rows) = processes {
                            bridge.set_processes(ModelRc::new(VecModel::from(rows)));
                        }
                    });
                }
            })
            .ok();
    }

    // ------------------------------------------------------------------
    // Navigation
    // ------------------------------------------------------------------

    fn navigate(self: &Arc<Self>, ui: &AppWindow, page: i32) {
        let page = page.clamp(0, PAGES - 1);
        {
            let bridge = ui.global::<Bridge>();
            if bridge.get_page() == page {
                self.on_navigate(ui, page);
                return;
            }
            bridge.set_page(page);
            bridge.set_detail_visible(false);
        }
        {
            let mut settings = self.settings.lock().unwrap();
            settings.last_page = page;
            let _ = config::save(&settings);
        }
        self.apply_monitor_flags(page);
        self.on_navigate(ui, page);
    }

    pub(crate) fn on_navigate(self: &Arc<Self>, ui: &AppWindow, page: i32) {
        self.publish_category(ui, page);
        match page {
            0 => self.publish_dashboard(ui),
            1 => self.publish_recommendations(ui),
            2 => self.publish_library(ui),
            3 => self.load_games(ui),
            8 => self.load_network(ui),
            11 => {
                self.load_appx(ui);
                self.load_apps(ui);
            }
            12 => self.load_services(ui),
            13 => {
                self.load_startup(ui);
                self.load_tasks(ui);
            }
            14 => self.load_plans(ui),
            15 => self.load_events(ui),
            16 => self.load_cleanup(ui),
            17 => self.load_drivers(ui),
            18 => self.load_backups(ui),
            19 => self.publish_dashboard(ui),
            20 => {
                let bridge = ui.global::<Bridge>();
                bridge.set_backup_location(
                    self.settings.lock().unwrap().backup_location.clone().into(),
                );
            }
            _ => {}
        }
        if page_category(page).is_some() && page != 2 {
            self.scan_page_category(ui, page);
        }
        if matches!(page, 3 | 4 | 5 | 6 | 7 | 8) {
            self.refresh_hardware(ui, false);
        }
    }

    fn scan_page_category(self: &Arc<Self>, ui: &AppWindow, page: i32) {
        let Some(category) = page_category(page) else {
            return;
        };
        if self.scanning.load(Ordering::Relaxed) {
            return;
        }
        let tweaks: Vec<Tweak> = self
            .engine
            .category(category)
            .into_iter()
            .cloned()
            .collect();
        let weak = ui.as_weak();
        let controller = Arc::clone(self);
        let engine = Arc::clone(&self.engine);
        self.runtime.spawn(async move {
            let statuses = tokio::task::spawn_blocking(move || {
                tweaks
                    .iter()
                    .map(|tweak| (tweak.id.clone(), engine.status(tweak)))
                    .collect::<Vec<_>>()
            })
            .await;
            if let Ok(statuses) = statuses {
                {
                    let mut map = controller.statuses.lock().unwrap();
                    for (id, status) in statuses {
                        map.insert(id, status);
                    }
                }
                let _ = weak.upgrade_in_event_loop(move |ui| {
                    controller.publish_category(&ui, page);
                    controller.publish_library(&ui);
                });
            }
        });
    }

    // ------------------------------------------------------------------
    // Modal and shared jobs
    // ------------------------------------------------------------------

    pub(crate) fn open_modal(
        &self,
        ui: &AppWindow,
        title: &str,
        body: &str,
        confirm: &str,
        danger: bool,
        pending: Pending,
    ) {
        *self.pending.lock().unwrap() = Some(pending);
        let bridge = ui.global::<Bridge>();
        bridge.set_modal_title(title.into());
        bridge.set_modal_body(body.into());
        bridge.set_modal_confirm_label(confirm.into());
        bridge.set_modal_danger(danger);
        bridge.set_modal_visible(true);
    }

    pub(crate) fn offload<T, F, D>(self: &Arc<Self>, ui: &AppWindow, work: F, done: D)
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T> + Send + 'static,
        D: FnOnce(&AppWindow, T) + Send + 'static,
    {
        let weak = ui.as_weak();
        self.runtime.spawn(async move {
            let result = tokio::task::spawn_blocking(work).await;
            let _ = weak.upgrade_in_event_loop(move |ui| match result {
                Ok(Ok(value)) => done(&ui, value),
                Ok(Err(error)) => show_error(&ui, "Operation failed", &error.to_string()),
                Err(error) => show_error(&ui, "Operation failed", &error.to_string()),
            });
        });
    }

    pub(crate) fn scan_all(self: &Arc<Self>, ui: &AppWindow, announce: bool) {
        if self.scanning.swap(true, Ordering::SeqCst) {
            return;
        }
        let weak = ui.as_weak();
        let controller = Arc::clone(self);
        ui.global::<Bridge>().set_scanning(true);
        self.runtime.spawn(async move {
            let engine = Arc::clone(&controller.engine);
            let result = tokio::task::spawn_blocking(move || engine.status_all()).await;
            controller.scanning.store(false, Ordering::SeqCst);
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.global::<Bridge>().set_scanning(false);
                match result {
                    Ok(statuses) => {
                        let map: HashMap<String, TweakStatus> = statuses.into_iter().collect();
                        let applied = map.values().filter(|s| s.applied == Some(true)).count();
                        *controller.statuses.lock().unwrap() = map;
                        controller.publish_library(&ui);
                        controller.publish_recommendations(&ui);
                        controller.publish_current_page(&ui);
                        controller.publish_nav_badges(&ui);
                        controller.publish_detail_if_open(&ui);
                        controller.publish_activity(&ui);
                        if announce {
                            record_activity(
                                ActivityKind::Scan,
                                "System scan completed",
                                &format!("{applied} tweaks already applied"),
                                true,
                            );
                            toast(
                                &ui,
                                "success",
                                "Scan complete",
                                &format!("{applied} tweaks are already applied on this PC."),
                            );
                        }
                    }
                    Err(error) => show_error(&ui, "System scan failed", &error.to_string()),
                }
            });
        });
    }

    fn create_backup(self: &Arc<Self>, ui: &AppWindow) {
        let label = format!("Manual backup {}", Local::now().format("%d %b %H:%M"));
        let engine = Arc::clone(&self.engine);
        let controller = Arc::clone(self);
        self.offload(
            ui,
            move || engine.create_manual_backup(&label),
            move |ui, count| {
                controller.load_backups(ui);
                controller.publish_activity(ui);
                toast(
                    ui,
                    "success",
                    "Backup created",
                    &format!("{count} applied tweak states were captured."),
                );
            },
        );
    }

    fn export_diagnostics(&self, ui: &AppWindow) {
        let Some(path) = rfd::FileDialog::new()
            .set_file_name("skeptical-diagnostics.txt")
            .add_filter("Text", &["txt"])
            .save_file()
        else {
            return;
        };
        let hardware = self.hardware.lock().unwrap().clone();
        let settings = self.settings.lock().unwrap().clone();
        let account = self
            .session
            .lock()
            .unwrap()
            .as_ref()
            .map(|s| s.email.clone())
            .unwrap_or_default();
        let mut text = String::from("Skeptical diagnostics\n=====================\n");
        text.push_str(&format!("Version: {}\n", env!("CARGO_PKG_VERSION")));
        text.push_str(&format!(
            "Windows build: {}\nAdmin: {}\nAccount: {}\nCatalogue: {}\n",
            skeptical_core::platform::windows_build(),
            win::is_admin(),
            account,
            catalogue().len()
        ));
        if let Some(h) = hardware {
            text.push_str(&format!(
                "CPU: {}\nGPU: {}\nRAM: {} bytes\nBoard: {}\nWindows: {} {} build {}.{}\n",
                h.cpu,
                h.gpus.first().map(|g| g.name.clone()).unwrap_or_default(),
                h.ram_total,
                h.motherboard,
                h.windows_product,
                h.windows_edition,
                h.windows_build,
                h.windows_ubr
            ));
        }
        text.push_str("\nRecent activity\n---------------\n");
        for item in activities().into_iter().take(60) {
            text.push_str(&format!(
                "{} [{}] {} — {}\n",
                item.at,
                item.kind.key(),
                item.title,
                item.detail
            ));
        }
        text.push_str(&format!(
            "\nSettings\n--------\nAnimations: {}\nNotifications: {}\nStart with Windows: {}\nFavourites: {}\n",
            settings.animations,
            settings.notifications,
            settings.start_with_windows,
            settings.favourite_tweaks.len()
        ));
        match std::fs::write(&path, text) {
            Ok(()) => toast(
                ui,
                "success",
                "Diagnostics exported",
                &path.to_string_lossy(),
            ),
            Err(error) => show_error(ui, "Export failed", &error.to_string()),
        }
    }

    fn apply_setting(&self, ui: &AppWindow, key: &str, value: bool) {
        let mut settings = self.settings.lock().unwrap();
        match key {
            "animations" => settings.animations = value,
            "notifications" => settings.notifications = value,
            "start-with-windows" => {
                if let Err(error) = config::set_start_with_windows(value) {
                    drop(settings);
                    ui.global::<Bridge>().set_start_with_windows(!value);
                    show_error(ui, "Could not change start-up", &error.to_string());
                    return;
                }
                settings.start_with_windows = value;
            }
            _ => return,
        }
        let _ = config::save(&settings);
        drop(settings);
        toast(
            ui,
            "success",
            "Settings saved",
            "The change applies immediately.",
        );
    }

    fn delete_account(self: &Arc<Self>, ui: &AppWindow) {
        let Some(token) = self
            .session
            .lock()
            .unwrap()
            .as_ref()
            .map(|s| s.token.clone())
        else {
            return;
        };
        let password = ui.global::<Bridge>().get_current_password().to_string();
        if password.is_empty() {
            toast(
                ui,
                "error",
                "Password required",
                "Enter your current password in Account security first.",
            );
            return;
        }
        let weak = ui.as_weak();
        let controller = Arc::clone(self);
        let client = self.auth.clone();
        self.runtime.spawn(async move {
            let result = client.delete_account(&token, &password).await;
            let _ = weak.upgrade_in_event_loop(move |ui| match result {
                Ok(()) => {
                    controller.session.lock().unwrap().take();
                    session::clear();
                    controller.show_login(&ui);
                    record_activity(
                        ActivityKind::Auth,
                        "Account deleted",
                        "Central account removed",
                        true,
                    );
                    toast(
                        &ui,
                        "success",
                        "Account deleted",
                        "The central account and its sessions were removed.",
                    );
                }
                Err(error) => show_error(&ui, "Account deletion failed", &error.to_string()),
            });
        });
    }

    fn restart_explorer(self: &Arc<Self>, ui: &AppWindow) {
        let controller = Arc::clone(self);
        self.offload(ui, win::restart_explorer, move |ui, ()| {
            let _ = &controller;
            record_activity(
                ActivityKind::Tool,
                "Explorer restarted",
                "Shell restarted to apply user-interface settings",
                true,
            );
            toast(
                ui,
                "success",
                "Explorer restarted",
                "Open windows are restored by Windows Shell.",
            );
        });
    }

    fn create_restore_point(self: &Arc<Self>, ui: &AppWindow) {
        if !win::is_admin() {
            show_error(
                ui,
                "Administrator rights required",
                "Restart Skeptical as administrator to create a restore point.",
            );
            return;
        }
        let weak = ui.as_weak();
        let _ = self;
        ui.global::<Bridge>().set_busy(true);
        ui.global::<Bridge>()
            .set_busy_text("Creating a Windows restore point".into());
        std::thread::spawn(move || {
            let result = win::create_restore_point("Skeptical optimisation");
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.global::<Bridge>().set_busy(false);
                match result {
                    Ok(()) => {
                        record_activity(
                            ActivityKind::Backup,
                            "Restore point created",
                            "Windows System Restore checkpoint",
                            true,
                        );
                        toast(
                            &ui,
                            "success",
                            "Restore point created",
                            "Windows created the checkpoint.",
                        );
                    }
                    Err(error) => show_error(&ui, "Restore point failed", &error.to_string()),
                }
            });
        });
    }

    // ------------------------------------------------------------------
    // Callback wiring
    // ------------------------------------------------------------------

    fn wire_callbacks(self: &Arc<Self>, ui: &AppWindow) {
        let bridge = ui.global::<Bridge>();

        {
            let (_, weak) = ctx!(self, ui);
            bridge.on_minimize_window(move || {
                if let Some(ui) = weak.upgrade() {
                    ui.window().set_minimized(true);
                }
            });
        }
        {
            let (_, weak) = ctx!(self, ui);
            bridge.on_maximize_window(move || {
                if let Some(ui) = weak.upgrade() {
                    let maximized = crate::window::toggle_maximize().unwrap_or_else(|| {
                        let window = ui.window();
                        window.set_maximized(!window.is_maximized());
                        window.is_maximized()
                    });
                    ui.global::<Bridge>().set_is_maximized(maximized);
                }
            });
        }
        {
            let (_, weak) = ctx!(self, ui);
            bridge.on_sync_window_state(move || {
                if let Some(ui) = weak.upgrade() {
                    if let Some(maximized) = crate::window::is_maximized() {
                        let bridge = ui.global::<Bridge>();
                        if bridge.get_is_maximized() != maximized {
                            bridge.set_is_maximized(maximized);
                        }
                    }
                }
            });
        }
        {
            let (_, weak) = ctx!(self, ui);
            bridge.on_close_window(move || {
                if let Some(ui) = weak.upgrade() {
                    let _ = ui.hide();
                    slint::quit_event_loop().ok();
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_toggle_sidebar(move || {
                if let Some(ui) = weak.upgrade() {
                    let bridge = ui.global::<Bridge>();
                    let value = !bridge.get_sidebar_collapsed();
                    bridge.set_sidebar_collapsed(value);
                    let _ = &controller;
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_navigate(move |page| {
                if let Some(ui) = weak.upgrade() {
                    controller.navigate(&ui, page);
                }
            });
        }

        // Authentication
        {
            let (_, weak) = ctx!(self, ui);
            bridge.on_switch_auth(move |mode| {
                if let Some(ui) = weak.upgrade() {
                    let bridge = ui.global::<Bridge>();
                    bridge.set_auth_mode(mode.clamp(0, 3));
                    bridge.set_auth_error("".into());
                    bridge.set_auth_info("".into());
                    bridge.set_auth_busy(false);
                    bridge.set_password("".into());
                    bridge.set_confirm_password("".into());
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_login(move || {
                let Some(ui) = weak.upgrade() else { return };
                let bridge = ui.global::<Bridge>();
                let email = bridge.get_email().to_string();
                let password = bridge.get_password().to_string();
                let email = match crate::auth::validation::validate_email(&email) {
                    Ok(email) => email,
                    Err(error) => {
                        bridge.set_auth_error(error.into());
                        return;
                    }
                };
                if password.is_empty() {
                    bridge.set_auth_error("Enter your password.".into());
                    return;
                }
                bridge.set_auth_error("".into());
                bridge.set_auth_busy(true);
                let client = controller.auth.clone();
                let controller2 = Arc::clone(&controller);
                let weak2 = ui.as_weak();
                controller.runtime.spawn(async move {
                    let result = client.login(&email, &password).await;
                    let _ = weak2.upgrade_in_event_loop(move |ui| {
                        controller2.finish_login(&ui, result);
                    });
                });
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_register(move || {
                let Some(ui) = weak.upgrade() else { return };
                let bridge = ui.global::<Bridge>();
                let email = bridge.get_email().to_string();
                let password = bridge.get_password().to_string();
                let confirm = bridge.get_confirm_password().to_string();
                let email = match crate::auth::validation::validate_registration(
                    &email, &password, &confirm,
                ) {
                    Ok(email) => email,
                    Err(error) => {
                        bridge.set_auth_error(error.into());
                        return;
                    }
                };
                bridge.set_auth_error("".into());
                bridge.set_auth_busy(true);
                let client = controller.auth.clone();
                let controller2 = Arc::clone(&controller);
                let weak2 = ui.as_weak();
                controller.runtime.spawn(async move {
                    let result = client.register(&email, &password).await;
                    if result.is_ok() {
                        record_activity(ActivityKind::Auth, "Account created", &email, true);
                    }
                    let _ = weak2.upgrade_in_event_loop(move |ui| {
                        controller2.finish_login(&ui, result);
                    });
                });
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_forgot_request(move || {
                let Some(ui) = weak.upgrade() else { return };
                let bridge = ui.global::<Bridge>();
                let email = bridge.get_email().to_string();
                let email = match crate::auth::validation::validate_email(&email) {
                    Ok(email) => email,
                    Err(error) => {
                        bridge.set_auth_error(error.into());
                        return;
                    }
                };
                bridge.set_auth_error("".into());
                bridge.set_auth_busy(true);
                let client = controller.auth.clone();
                let weak2 = ui.as_weak();
                controller.runtime.spawn(async move {
                    let result = client.forgot_password(&email).await;
                    let _ = weak2.upgrade_in_event_loop(move |ui| {
                        let bridge = ui.global::<Bridge>();
                        bridge.set_auth_busy(false);
                        match result {
                            Ok(message) => {
                                bridge.set_auth_info(message.into());
                                bridge.set_auth_mode(3);
                            }
                            Err(error) => bridge.set_auth_error(error.to_string().into()),
                        }
                    });
                });
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_reset_password(move || {
                let Some(ui) = weak.upgrade() else { return };
                let bridge = ui.global::<Bridge>();
                let token = bridge.get_reset_token().to_string();
                let password = bridge.get_password().to_string();
                let confirm = bridge.get_confirm_password().to_string();
                if let Err(error) = crate::auth::validation::validate_password(&password) {
                    bridge.set_auth_error(error.into());
                    return;
                }
                if password != confirm {
                    bridge.set_auth_error("The passwords do not match.".into());
                    return;
                }
                if token.trim().len() < 20 {
                    bridge.set_auth_error("Enter the reset token from your email.".into());
                    return;
                }
                bridge.set_auth_busy(true);
                bridge.set_auth_error("".into());
                let client = controller.auth.clone();
                let weak2 = ui.as_weak();
                controller.runtime.spawn(async move {
                    let result = client.reset_password(token.trim(), &password).await;
                    let _ = weak2.upgrade_in_event_loop(move |ui| {
                        let bridge = ui.global::<Bridge>();
                        bridge.set_auth_busy(false);
                        match result {
                            Ok(message) => {
                                bridge.set_auth_mode(0);
                                bridge.set_password("".into());
                                bridge.set_confirm_password("".into());
                                bridge.set_reset_token("".into());
                                bridge.set_auth_info(message.into());
                            }
                            Err(error) => bridge.set_auth_error(error.to_string().into()),
                        }
                    });
                });
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_logout(move || {
                let Some(ui) = weak.upgrade() else { return };
                let token = controller
                    .session
                    .lock()
                    .unwrap()
                    .as_ref()
                    .map(|s| s.token.clone());
                controller.session.lock().unwrap().take();
                session::clear();
                record_activity(
                    ActivityKind::Auth,
                    "Signed out",
                    "Session cleared from this PC",
                    true,
                );
                controller.show_login(&ui);
                controller.publish_activity(&ui);
                if let Some(token) = token {
                    let client = controller.auth.clone();
                    controller.runtime.spawn(async move {
                        let _ = client.logout(&token).await;
                    });
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_change_password(move || {
                let Some(ui) = weak.upgrade() else { return };
                let bridge = ui.global::<Bridge>();
                let current = bridge.get_current_password().to_string();
                let new = bridge.get_new_password().to_string();
                if let Err(error) = crate::auth::validation::validate_password(&new) {
                    bridge.set_account_message(error.into());
                    return;
                }
                let Some(token) = controller
                    .session
                    .lock()
                    .unwrap()
                    .as_ref()
                    .map(|s| s.token.clone())
                else {
                    bridge.set_account_message("Sign in again to change your password.".into());
                    return;
                };
                bridge.set_account_message("Updating password…".into());
                let client = controller.auth.clone();
                let weak2 = ui.as_weak();
                controller.runtime.spawn(async move {
                    let result = client.change_password(&token, &current, &new).await;
                    let _ = weak2.upgrade_in_event_loop(move |ui| {
                        let bridge = ui.global::<Bridge>();
                        match result {
                            Ok(message) => {
                                bridge.set_account_message(message.into());
                                bridge.set_current_password("".into());
                                bridge.set_new_password("".into());
                                record_activity(
                                    ActivityKind::Auth,
                                    "Password changed",
                                    "Other sessions signed out",
                                    true,
                                );
                            }
                            Err(error) => bridge.set_account_message(error.to_string().into()),
                        }
                    });
                });
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_delete_account(move || {
                if let Some(ui) = weak.upgrade() {
                    controller.open_modal(
                        &ui,
                        "Delete your Skeptical account?",
                        "This permanently removes the account, its sessions and reset tokens from the central database. Local backups and settings stay on this PC. This cannot be undone.",
                        "Delete account",
                        true,
                        Pending::DeleteAccount,
                    );
                }
            });
        }
        {
            let (_, weak) = ctx!(self, ui);
            bridge.on_relaunch_elevated(move || {
                let Some(ui) = weak.upgrade() else { return };
                if win::is_admin() {
                    toast(
                        &ui,
                        "success",
                        "Already elevated",
                        "Skeptical is running with administrator rights.",
                    );
                    return;
                }
                match win::relaunch_elevated() {
                    Ok(()) => {
                        let _ = ui.hide();
                        slint::quit_event_loop().ok();
                    }
                    Err(error) => show_error(&ui, "Elevation failed", &error.to_string()),
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_open_diagnostics(move || {
                let _ = &controller;
                if let Ok(dir) = util::logs_dir() {
                    let _ = std::process::Command::new("explorer.exe").arg(dir).spawn();
                }
                if let Some(ui) = weak.upgrade() {
                    toast(
                        &ui,
                        "success",
                        "Log folder opened",
                        "Application logs and diagnostics live in this folder.",
                    );
                }
            });
        }

        // Library filters and selection
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_set_search(move |value| {
                if let Some(ui) = weak.upgrade() {
                    ui.global::<Bridge>().set_search(value);
                    controller.publish_library(&ui);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_set_category(move |value| {
                if let Some(ui) = weak.upgrade() {
                    ui.global::<Bridge>().set_category_filter(value);
                    controller.publish_library(&ui);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_set_risk(move |value| {
                if let Some(ui) = weak.upgrade() {
                    ui.global::<Bridge>().set_risk_filter(value);
                    controller.publish_library(&ui);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_set_status(move |value| {
                if let Some(ui) = weak.upgrade() {
                    ui.global::<Bridge>().set_status_filter(value);
                    controller.publish_library(&ui);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_set_sort(move |value| {
                if let Some(ui) = weak.upgrade() {
                    ui.global::<Bridge>().set_sort_mode(value);
                    controller.publish_library(&ui);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_toggle_favourite_filter(move || {
                if let Some(ui) = weak.upgrade() {
                    let bridge = ui.global::<Bridge>();
                    let value = !bridge.get_favourite_filter();
                    bridge.set_favourite_filter(value);
                    controller.publish_library(&ui);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_toggle_select(move |id| {
                if let Some(ui) = weak.upgrade() {
                    let id = id.to_string();
                    {
                        let mut selected = controller.selected.lock().unwrap();
                        if !selected.remove(&id) {
                            selected.insert(id);
                        }
                    }
                    controller.publish_library(&ui);
                    controller.publish_current_page(&ui);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_select_all(move || {
                if let Some(ui) = weak.upgrade() {
                    let ids = controller.visible.lock().unwrap().clone();
                    controller.selected.lock().unwrap().extend(ids);
                    controller.publish_library(&ui);
                    controller.publish_current_page(&ui);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_deselect_all(move || {
                if let Some(ui) = weak.upgrade() {
                    controller.selected.lock().unwrap().clear();
                    controller.publish_library(&ui);
                    controller.publish_current_page(&ui);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_select_safe(move || {
                if let Some(ui) = weak.upgrade() {
                    let statuses = controller.statuses.lock().unwrap().clone();
                    let visible = controller.visible.lock().unwrap().clone();
                    let mut selected = controller.selected.lock().unwrap();
                    for id in &visible {
                        if let Some(tweak) = catalogue().iter().find(|t| &t.id == id) {
                            let applied = statuses.get(id).and_then(|s| s.applied).unwrap_or(false);
                            if tweak.risk == Risk::Low
                                && tweak.compatibility(controller.engine.build())
                                && !applied
                            {
                                selected.insert(id.clone());
                            }
                        }
                    }
                    drop(selected);
                    controller.publish_library(&ui);
                    controller.publish_current_page(&ui);
                    toast(
                        &ui,
                        "success",
                        "Safe tweaks selected",
                        "Low-risk, compatible and unapplied tweaks are selected.",
                    );
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_open_detail(move |id| {
                if let Some(ui) = weak.upgrade() {
                    controller.show_detail(&ui, id.as_str());
                }
            });
        }
        {
            let (_, weak) = ctx!(self, ui);
            bridge.on_close_detail(move || {
                if let Some(ui) = weak.upgrade() {
                    ui.global::<Bridge>().set_detail_visible(false);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_toggle_favourite(move |id| {
                if let Some(ui) = weak.upgrade() {
                    let id = id.to_string();
                    {
                        let mut settings = controller.settings.lock().unwrap();
                        if !settings.favourite_tweaks.remove(&id) {
                            settings.favourite_tweaks.insert(id.clone());
                        }
                        let _ = config::save(&settings);
                    }
                    controller.publish_library(&ui);
                    controller.publish_current_page(&ui);
                    controller.show_detail(&ui, &id);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_apply_one(move |id| {
                let Some(ui) = weak.upgrade() else { return };
                controller.open_modal(
                    &ui,
                    "Apply this tweak?",
                    "Skeptical saves the current value, applies the change and verifies the result. You can restore the saved value at any time.",
                    "Apply tweak",
                    false,
                    Pending::Apply(vec![id.to_string()]),
                );
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_revert_one(move |id| {
                let Some(ui) = weak.upgrade() else { return };
                controller.open_modal(
                    &ui,
                    "Restore the previous state?",
                    "Skeptical writes the newest saved value for this tweak and verifies the result.",
                    "Restore",
                    false,
                    Pending::Revert(vec![id.to_string()]),
                );
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_apply_selected(move || {
                let Some(ui) = weak.upgrade() else { return };
                let ids: Vec<String> = controller.selected.lock().unwrap().iter().cloned().collect();
                if ids.is_empty() {
                    toast(&ui, "warning", "Nothing selected", "Select at least one tweak first.");
                    return;
                }
                let high = ids
                    .iter()
                    .filter_map(|id| catalogue().iter().find(|t| &t.id == id))
                    .filter(|t| t.risk == Risk::High)
                    .count();
                let body = if high > 0 {
                    format!(
                        "{} tweaks will be applied. {high} are high risk. Every original value is saved before it changes.",
                        ids.len()
                    )
                } else {
                    format!(
                        "{} tweaks will be applied. Every value is verified after the change.",
                        ids.len()
                    )
                };
                controller.open_modal(
                    &ui,
                    "Apply selected tweaks?",
                    &body,
                    "Apply tweaks",
                    high > 0,
                    Pending::Apply(ids),
                );
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_revert_selected(move || {
                let Some(ui) = weak.upgrade() else { return };
                let ids: Vec<String> = controller.selected.lock().unwrap().iter().cloned().collect();
                if ids.is_empty() {
                    toast(&ui, "warning", "Nothing selected", "Select at least one tweak first.");
                    return;
                }
                controller.open_modal(
                    &ui,
                    "Restore selected tweaks?",
                    &format!(
                        "Skeptical restores the newest saved value for {} tweaks and verifies each one.",
                        ids.len()
                    ),
                    "Restore tweaks",
                    false,
                    Pending::Revert(ids),
                );
            });
        }

        // Quick actions
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_scan_system(move || {
                if let Some(ui) = weak.upgrade() {
                    controller.scan_all(&ui, true);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_quick_scan(move || {
                if let Some(ui) = weak.upgrade() {
                    controller.scan_all(&ui, false);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_open_library(move || {
                if let Some(ui) = weak.upgrade() {
                    controller.navigate(&ui, 2);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_create_backup(move || {
                if let Some(ui) = weak.upgrade() {
                    controller.create_backup(&ui);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_save_restore_point(move || {
                if let Some(ui) = weak.upgrade() {
                    controller.open_modal(
                        &ui,
                        "Create a Windows restore point?",
                        "Windows System Restore creates a checkpoint. This needs administrator rights and can take a minute. If System Restore is disabled, Windows reports an error.",
                        "Create restore point",
                        false,
                        Pending::RestorePoint,
                    );
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_refresh_dashboard(move || {
                if let Some(ui) = weak.upgrade() {
                    controller.publish_dashboard(&ui);
                    controller.refresh_hardware(&ui, true);
                }
            });
        }

        // Modal and shared settings
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_confirm_modal(move || {
                let Some(ui) = weak.upgrade() else { return };
                ui.global::<Bridge>().set_modal_visible(false);
                let pending = controller.pending.lock().unwrap().take();
                if let Some(pending) = pending {
                    controller.execute_pending(&ui, pending);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_cancel_modal(move || {
                if let Some(ui) = weak.upgrade() {
                    ui.global::<Bridge>().set_modal_visible(false);
                    *controller.pending.lock().unwrap() = None;
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_toggle_setting(move |key, value| {
                if let Some(ui) = weak.upgrade() {
                    controller.apply_setting(&ui, key.as_str(), value);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_refresh_all(move || {
                if let Some(ui) = weak.upgrade() {
                    controller.scan_all(&ui, true);
                    controller.refresh_hardware(&ui, false);
                    let page = ui.global::<Bridge>().get_page();
                    controller.on_navigate(&ui, page);
                }
            });
        }
        {
            let (controller, weak) = ctx!(self, ui);
            bridge.on_export_diagnostics(move || {
                if let Some(ui) = weak.upgrade() {
                    controller.export_diagnostics(&ui);
                }
            });
        }

        self.wire_subsystems(ui);
    }

    // ------------------------------------------------------------------
    // Pending actions
    // ------------------------------------------------------------------

    fn execute_pending(self: &Arc<Self>, ui: &AppWindow, pending: Pending) {
        match pending {
            Pending::Apply(ids) => self.run_apply(ui, ids, false),
            Pending::Revert(ids) => self.run_apply(ui, ids, true),
            Pending::ServiceChange {
                service,
                display,
                start,
            } => self.change_service(ui, service, display, start),
            Pending::ToggleTask {
                path,
                name,
                enabled,
            } => self.change_task(ui, path, name, enabled),
            Pending::RemoveAppx { package, name } => self.remove_appx(ui, package, name),
            Pending::UninstallApp { command, name } => self.uninstall_app(ui, command, name),
            Pending::RestoreBackup(path) => self.restore_backup(ui, path),
            Pending::DeleteBackup(path) => self.delete_backup(ui, path),
            Pending::DeleteAccount => self.delete_account(ui),
            Pending::RestorePoint => self.create_restore_point(ui),
            Pending::RestartExplorer => self.restart_explorer(ui),
            Pending::Cleanup(ids) => self.perform_cleanup(ui, ids),
        }
    }

    fn run_apply(self: &Arc<Self>, ui: &AppWindow, ids: Vec<String>, revert: bool) {
        let weak = ui.as_weak();
        let controller = Arc::clone(self);
        {
            let bridge = ui.global::<Bridge>();
            bridge.set_busy(true);
            bridge.set_busy_progress(0.0);
            bridge.set_busy_text(
                if revert {
                    "Restoring selected tweaks"
                } else {
                    "Applying selected tweaks"
                }
                .into(),
            );
        }
        self.runtime.spawn(async move {
            let total = ids.len().max(1);
            let mut succeeded = 0usize;
            let mut failed = 0usize;
            let mut restart = false;
            for (index, id) in ids.iter().enumerate() {
                let Some(tweak) = controller.engine.tweak(id).cloned() else {
                    failed += 1;
                    continue;
                };
                let engine = Arc::clone(&controller.engine);
                let direction = revert;
                let result = tokio::task::spawn_blocking(move || {
                    let outcome = if direction {
                        engine.revert(&tweak)
                    } else {
                        engine.apply(&tweak)
                    };
                    let status = engine.status(&tweak);
                    (outcome, status)
                })
                .await;
                match result {
                    Ok((outcome, status)) => {
                        controller
                            .statuses
                            .lock()
                            .unwrap()
                            .insert(id.clone(), status);
                        if outcome.success {
                            succeeded += 1;
                        } else {
                            failed += 1;
                        }
                        if outcome.restart != Restart::None {
                            restart = true;
                        }
                    }
                    Err(_) => failed += 1,
                }
                let progress = (index + 1) as f32 / total as f32;
                let _ = weak.upgrade_in_event_loop(move |ui| {
                    ui.global::<Bridge>().set_busy_progress(progress);
                });
            }
            let _ = weak.upgrade_in_event_loop(move |ui| {
                let bridge = ui.global::<Bridge>();
                bridge.set_busy(false);
                controller.publish_library(&ui);
                controller.publish_current_page(&ui);
                controller.publish_nav_badges(&ui);
                controller.publish_detail_if_open(&ui);
                controller.publish_activity(&ui);
                if failed == 0 {
                    toast(
                        &ui,
                        "success",
                        if revert { "Tweaks restored" } else { "Tweaks applied" },
                        &format!(
                            "{succeeded} operations completed and verified.{}",
                            if restart {
                                " Some changes need Explorer or Windows to restart."
                            } else {
                                ""
                            }
                        ),
                    );
                } else {
                    show_error(
                        &ui,
                        "Some operations failed",
                        &format!(
                            "{succeeded} completed and verified, {failed} failed. Open the activity list for details."
                        ),
                    );
                }
            });
        });
    }
}

// ----------------------------------------------------------------------
// Shared helpers
// ----------------------------------------------------------------------

pub(crate) fn page_category(page: i32) -> Option<Category> {
    match page {
        3 => Some(Category::Gaming),
        4 => Some(Category::Cpu),
        5 => Some(Category::Gpu),
        6 => Some(Category::Ram),
        7 => Some(Category::Storage),
        8 => Some(Category::Network),
        9 => Some(Category::Windows),
        10 => Some(Category::Privacy),
        12 => Some(Category::Services),
        13 => Some(Category::Startup),
        14 => Some(Category::Power),
        _ => None,
    }
}

pub(crate) fn toast(ui: &AppWindow, kind: &str, title: &str, body: &str) {
    let bridge = ui.global::<Bridge>();
    bridge.set_toast_kind(kind.into());
    bridge.set_toast_title(title.into());
    bridge.set_toast_body(body.into());
    bridge.set_toast_visible(true);
}

pub(crate) fn show_error(ui: &AppWindow, title: &str, body: &str) {
    toast(ui, "error", title, body);
}

pub(crate) fn publish_live(ui: &AppWindow, sample: &Sample) {
    let bridge = ui.global::<Bridge>();
    bridge.set_cpu_usage_text(format!("{:.0}%", sample.cpu).into());
    bridge.set_ram_usage_text(format!("{:.0}%", sample.ram).into());
    bridge.set_gpu_usage_text(format!("{:.0}%", sample.gpu).into());
    bridge.set_disk_usage_text(format!("{:.1} MB/s", sample.disk).into());
    bridge.set_net_down_text(format!("{:.1} MB/s", sample.net_down / 1024.0 / 1024.0).into());
    bridge.set_net_up_text(format!("{:.1} MB/s", sample.net_up / 1024.0 / 1024.0).into());
    bridge.set_cpu_temp(
        sample
            .cpu_temp
            .map(|t| format!("{t:.0} °C"))
            .unwrap_or_else(|| "N/A".into())
            .into(),
    );
    bridge.set_gpu_temp("N/A".into());
    bridge.set_process_count(sample.process_count.to_string().into());
    bridge.set_uptime_text(format_uptime(sample.uptime).into());
    let stats = vec![
        StatCard {
            label: "CPU LOAD".into(),
            value: format!("{:.0}%", sample.cpu).into(),
            sub: "Live processor utilisation".into(),
            icon: 4,
            accent: slint::Color::from_rgb_u8(168, 85, 247),
        },
        StatCard {
            label: "MEMORY".into(),
            value: format!("{:.0}%", sample.ram).into(),
            sub: format!("{} processes", sample.process_count).into(),
            icon: 6,
            accent: slint::Color::from_rgb_u8(69, 214, 154),
        },
        StatCard {
            label: "GRAPHICS".into(),
            value: format!("{:.0}%", sample.gpu).into(),
            sub: "GPU engine utilisation".into(),
            icon: 5,
            accent: slint::Color::from_rgb_u8(192, 132, 252),
        },
        StatCard {
            label: "DISK I/O".into(),
            value: format!("{:.1} MB/s", sample.disk).into(),
            sub: "Combined read and write".into(),
            icon: 7,
            accent: slint::Color::from_rgb_u8(242, 184, 92),
        },
    ];
    bridge.set_dash_stats(ModelRc::new(VecModel::from(stats)));
}

pub(crate) fn format_uptime(seconds: u64) -> String {
    let days = seconds / 86_400;
    let hours = (seconds % 86_400) / 3_600;
    let minutes = (seconds % 3_600) / 60;
    if days > 0 {
        format!("{days}d {hours}h {minutes}m")
    } else {
        format!("{hours}h {minutes}m")
    }
}
