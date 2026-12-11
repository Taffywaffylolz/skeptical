//! The optimisation engine: validate, capture, execute, verify, roll back.
//! UI code never performs system work itself.

use std::sync::Arc;

use anyhow::{bail, Context, Result};
use chrono::Local;
use uuid::Uuid;

use crate::backup::manager::{
    record_activity, ActivityKind, BackupEntry, BackupFile, BackupStore, OriginalState,
};
use crate::backup::restore::{current_matches, restore_original};
use crate::model::{Action, Category, Hive, RegValue, SpiSetting, Tweak};
use crate::platform::{inventory, registry, win};
use crate::system;

#[derive(Clone, Debug, Default)]
pub struct TweakStatus {
    pub applied: Option<bool>,
    pub detail: String,
    pub error: Option<String>,
    pub admin_required: bool,
    pub compatible: bool,
}

#[derive(Clone, Debug)]
pub struct OperationOutcome {
    pub tweak_id: String,
    pub tweak_name: String,
    pub success: bool,
    pub message: String,
    pub verified: bool,
    pub restart: crate::model::Restart,
}

#[derive(Clone, Debug)]
pub struct DashboardSnapshot {
    pub hardware: system::HardwareInfo,
    pub stats: system::LiveStats,
}

pub struct Engine {
    tweaks: Arc<Vec<Tweak>>,
    store: BackupStore,
    build: u32,
    admin: bool,
}

impl Engine {
    pub fn new(tweaks: Vec<Tweak>) -> Result<Self> {
        Ok(Self {
            tweaks: Arc::new(tweaks),
            store: BackupStore::new()?,
            build: crate::platform::windows_build(),
            admin: win::is_admin(),
        })
    }

    pub fn tweaks(&self) -> &[Tweak] {
        &self.tweaks
    }

    pub fn tweaks_arc(&self) -> Arc<Vec<Tweak>> {
        Arc::clone(&self.tweaks)
    }

    pub fn is_admin(&self) -> bool {
        self.admin
    }

    pub fn build(&self) -> u32 {
        self.build
    }

    pub fn backups(&self) -> &BackupStore {
        &self.store
    }

    pub fn tweak(&self, id: &str) -> Option<&Tweak> {
        self.tweaks.iter().find(|t| t.id == id)
    }

    // -----------------------------------------------------------------------
    // Detection
    // -----------------------------------------------------------------------

    pub fn detect(&self, tweak: &Tweak) -> Result<bool> {
        match &tweak.action {
            Action::Registry(reg) => {
                let current = registry::read(reg.hive, &reg.path, &reg.name)?;
                if reg.delete {
                    Ok(current.is_none())
                } else {
                    Ok(current.as_ref() == Some(&reg.value))
                }
            }
            Action::ServiceStart { service, start } => Ok(win::service_start(service)?
                .map(|current| current == *start)
                .unwrap_or(false)),
            Action::ScheduledTask { path, disable } => {
                let states = win::task_states()?;
                match states.get(path) {
                    Some(enabled) => Ok(*enabled == !*disable),
                    None => bail!("This scheduled task is not present on this PC"),
                }
            }
            Action::PowerSetting {
                subgroup,
                setting,
                ac,
                dc,
            } => match win::power_value(subgroup, setting)? {
                Some((current_ac, current_dc)) => Ok(current_ac == *ac && current_dc == *dc),
                None => bail!("This power setting is not exposed by this PC"),
            },
            Action::SystemParameter { setting, value } => Ok(win::spi_get(*setting)? == *value),
            Action::OptionalFeature { feature, enable } => {
                if !win::is_admin() {
                    bail!("Administrator rights are required to inspect Windows features");
                }
                let states = win::feature_states()?;
                match states.get(feature) {
                    Some(enabled) => Ok(*enabled == *enable),
                    None => bail!("Windows does not offer the optional feature {feature}"),
                }
            }
            Action::Capability { capability, allow } => {
                let current = win::capability_value(capability)?;
                let enabled = current.as_deref() != Some("Deny");
                Ok(enabled == *allow)
            }
        }
    }

    pub fn describe_current(&self, tweak: &Tweak) -> String {
        match &tweak.action {
            Action::Registry(reg) => match registry::read(reg.hive, &reg.path, &reg.name) {
                Ok(Some(value)) => format!("Current value: {}", value.describe()),
                Ok(None) => "Not configured on this PC".into(),
                Err(e) => format!("Cannot read value: {e}"),
            },
            Action::ServiceStart { service, .. } => match win::service_start(service) {
                Ok(Some(start)) => format!("Current startup type: {}", start.label()),
                Ok(None) => "Service not found".into(),
                Err(e) => format!("Cannot query service: {e}"),
            },
            Action::ScheduledTask { path, .. } => match win::task_states() {
                Ok(states) => match states.get(path) {
                    Some(true) => "Current state: Enabled".into(),
                    Some(false) => "Current state: Disabled".into(),
                    None => "Task not present".into(),
                },
                Err(e) => format!("Cannot query tasks: {e}"),
            },
            Action::PowerSetting {
                subgroup, setting, ..
            } => match win::power_value(subgroup, setting) {
                Ok(Some((ac, dc))) => format!("Current AC {ac} / battery {dc}"),
                Ok(None) => "Setting unavailable".into(),
                Err(e) => format!("Cannot query power setting: {e}"),
            },
            Action::SystemParameter { setting, .. } => match win::spi_get(*setting) {
                Ok(value) => format!("Current state: {}", if value { "On" } else { "Off" }),
                Err(e) => format!("Cannot query setting: {e}"),
            },
            Action::OptionalFeature { feature, .. } => match win::feature_states() {
                Ok(states) => match states.get(feature) {
                    Some(true) => "Current state: Enabled".into(),
                    Some(false) => "Current state: Disabled".into(),
                    None => "Feature not available".into(),
                },
                Err(_) => "Requires administrator rights to inspect".into(),
            },
            Action::Capability { capability, .. } => match win::capability_value(capability) {
                Ok(Some(value)) => format!("Current permission: {value}"),
                Ok(None) => "Windows default (allow if an app asks)".into(),
                Err(e) => format!("Cannot read permission: {e}"),
            },
        }
    }

    pub fn status(&self, tweak: &Tweak) -> TweakStatus {
        let compatible = tweak.compatibility(self.build);
        let admin_required = needs_admin(&tweak.action);
        match self.detect(tweak) {
            Ok(applied) => TweakStatus {
                applied: Some(applied),
                detail: self.describe_current(tweak),
                error: None,
                admin_required,
                compatible,
            },
            Err(error) => TweakStatus {
                applied: None,
                detail: self.describe_current(tweak),
                error: Some(error.to_string()),
                admin_required,
                compatible,
            },
        }
    }

    pub fn status_all(&self) -> Vec<(String, TweakStatus)> {
        self.tweaks
            .iter()
            .map(|t| (t.id.clone(), self.status(t)))
            .collect()
    }

    // -----------------------------------------------------------------------
    // Capture / backup
    // -----------------------------------------------------------------------

    fn capture_original(&self, tweak: &Tweak) -> Result<OriginalState> {
        match &tweak.action {
            Action::Registry(reg) => Ok(OriginalState::Registry {
                existed: registry::read(reg.hive, &reg.path, &reg.name)?.is_some(),
                value: registry::read(reg.hive, &reg.path, &reg.name)?,
            }),
            Action::ServiceStart { service, .. } => Ok(OriginalState::ServiceStart {
                start: win::service_start(service)?.map(|s| s as u32),
            }),
            Action::ScheduledTask { path, .. } => {
                let states = win::task_states()?;
                let enabled = states
                    .get(path)
                    .copied()
                    .ok_or_else(|| anyhow::anyhow!("scheduled task not found"))?;
                Ok(OriginalState::TaskEnabled { enabled })
            }
            Action::PowerSetting {
                subgroup, setting, ..
            } => {
                let (ac, dc) = win::power_value(subgroup, setting)?
                    .ok_or_else(|| anyhow::anyhow!("power setting not found"))?;
                Ok(OriginalState::PowerValues {
                    ac: Some(ac),
                    dc: Some(dc),
                })
            }
            Action::SystemParameter { setting, .. } => Ok(OriginalState::SystemParameter {
                value: win::spi_get(*setting)?,
            }),
            Action::OptionalFeature { feature, .. } => Ok(OriginalState::Feature {
                enabled: win::feature_states()?
                    .get(feature)
                    .copied()
                    .ok_or_else(|| anyhow::anyhow!("optional feature not found"))?,
            }),
            Action::Capability { capability, .. } => Ok(OriginalState::Capability {
                value: win::capability_value(capability)?,
            }),
        }
    }

    fn make_entry(&self, tweak: &Tweak, original: OriginalState) -> BackupEntry {
        BackupEntry {
            backup_id: Uuid::new_v4(),
            tweak_id: tweak.id.clone(),
            tweak_name: tweak.name.clone(),
            action: tweak.action.clone(),
            original,
            created_at: Local::now().to_rfc3339(),
            verified: false,
        }
    }

    // -----------------------------------------------------------------------
    // Execute
    // -----------------------------------------------------------------------

    fn execute(&self, tweak: &Tweak) -> Result<()> {
        match &tweak.action {
            Action::Registry(reg) => {
                if reg.delete {
                    registry::delete_value(reg.hive, &reg.path, &reg.name)
                } else {
                    registry::write(reg.hive, &reg.path, &reg.name, &reg.value)
                }
            }
            Action::ServiceStart { service, start } => win::set_service_start(service, *start),
            Action::ScheduledTask { path, disable } => win::set_task_enabled(path, !*disable),
            Action::PowerSetting {
                subgroup,
                setting,
                ac,
                dc,
            } => win::set_power_value(subgroup, setting, *ac, *dc),
            Action::SystemParameter { setting, value } => win::spi_set(*setting, *value),
            Action::OptionalFeature { feature, enable } => {
                win::set_feature_enabled(feature, *enable)
            }
            Action::Capability { capability, allow } => win::set_capability(capability, *allow),
        }
    }

    /// Apply one tweak. The function is deliberately synchronous so the caller
    /// can run it on a worker thread; the GUI never waits on it.
    pub fn apply(&self, tweak: &Tweak) -> OperationOutcome {
        if !tweak.compatibility(self.build) {
            return self.fail(tweak, "This tweak does not support your Windows build.");
        }
        if needs_admin(&tweak.action) && !self.admin {
            return self.fail(
                tweak,
                "Administrator rights are required. Relaunch Skeptical as administrator.",
            );
        }
        match self.detect(tweak) {
            Ok(true) => {
                return OperationOutcome {
                    tweak_id: tweak.id.clone(),
                    tweak_name: tweak.name.clone(),
                    success: true,
                    message: "Already applied. Nothing changed.".into(),
                    verified: true,
                    restart: tweak.restart,
                }
            }
            Ok(false) => {}
            Err(_) => {
                // Detection can need elevation (DISM). Continue and let execution decide.
            }
        }

        let original = match self.capture_original(tweak) {
            Ok(original) => original,
            Err(e) => return self.fail(tweak, &format!("Could not record the current state: {e}")),
        };
        let mut entry = self.make_entry(tweak, original.clone());
        let backup_path = match self.store.save_entry(&entry, &tweak.name) {
            Ok(path) => path,
            Err(e) => return self.fail(tweak, &format!("Could not write a backup: {e}")),
        };
        let _ = backup_path;

        if let Err(e) = self.execute(tweak) {
            let detail = format!("{e}");
            record_activity(ActivityKind::Error, &tweak.name, &detail, false);
            return self.fail(tweak, &format!("The change failed: {detail}"));
        }

        // Verification: a tweak is never reported successful until the new
        // state is read back from Windows.
        let mut verified = matches!(self.detect(tweak), Ok(true));
        if !verified {
            std::thread::sleep(std::time::Duration::from_millis(250));
            verified = matches!(self.detect(tweak), Ok(true));
        }
        if !verified {
            entry.verified = false;
            let rollback = restore_original(&tweak.action, &entry.original);
            let detail = match rollback {
                Ok(()) => "Windows did not accept the change. The previous state was restored."
                    .to_string(),
                Err(e) => format!("Windows did not accept the change, and rollback failed: {e}"),
            };
            record_activity(ActivityKind::Error, &tweak.name, &detail, false);
            return self.fail(tweak, &detail);
        }

        record_activity(
            ActivityKind::Applied,
            &tweak.name,
            &format!(
                "{} — backup {}",
                tweak.summary,
                entry.original.restore_label()
            ),
            true,
        );
        OperationOutcome {
            tweak_id: tweak.id.clone(),
            tweak_name: tweak.name.clone(),
            success: true,
            message: "Applied and verified.".into(),
            verified: true,
            restart: tweak.restart,
        }
    }

    fn fail(&self, tweak: &Tweak, message: &str) -> OperationOutcome {
        OperationOutcome {
            tweak_id: tweak.id.clone(),
            tweak_name: tweak.name.clone(),
            success: false,
            message: message.to_string(),
            verified: false,
            restart: tweak.restart,
        }
    }

    /// Restore the newest recorded original value for a tweak.
    pub fn revert(&self, tweak: &Tweak) -> OperationOutcome {
        let backups = match self.store.list() {
            Ok(list) => list,
            Err(e) => return self.fail(tweak, &format!("Cannot read backups: {e}")),
        };
        let found = backups.into_iter().find_map(|summary| {
            summary
                .file
                .entries
                .into_iter()
                .find(|entry| entry.tweak_id == tweak.id)
        });
        let Some(entry) = found else {
            return self.fail(tweak, "No backup exists for this tweak.");
        };
        if needs_admin(&tweak.action) && !self.admin {
            return self.fail(
                tweak,
                "Administrator rights are required to revert this tweak.",
            );
        }
        match restore_original(&tweak.action, &entry.original) {
            Ok(()) => {
                let verified = current_matches(&tweak.action, &entry.original).unwrap_or(false);
                if verified {
                    record_activity(
                        ActivityKind::Reverted,
                        &tweak.name,
                        &entry.original.restore_label(),
                        true,
                    );
                    OperationOutcome {
                        tweak_id: tweak.id.clone(),
                        tweak_name: tweak.name.clone(),
                        success: true,
                        message: "Previous state restored and verified.".into(),
                        verified: true,
                        restart: tweak.restart,
                    }
                } else {
                    record_activity(
                        ActivityKind::Error,
                        &tweak.name,
                        "Restore could not be verified",
                        false,
                    );
                    self.fail(
                        tweak,
                        "The restore could not be verified. Check Windows settings.",
                    )
                }
            }
            Err(e) => {
                record_activity(ActivityKind::Error, &tweak.name, &e.to_string(), false);
                self.fail(tweak, &format!("Restore failed: {e}"))
            }
        }
    }

    pub fn create_manual_backup(&self, label: &str) -> Result<usize> {
        let mut entries = Vec::new();
        for tweak in self.tweaks.iter() {
            if !matches!(self.detect(tweak), Ok(true)) {
                continue;
            }
            if let Ok(original) = self.capture_original(tweak) {
                entries.push(self.make_entry(tweak, original));
            }
        }
        if entries.is_empty() {
            bail!("No applied tweaks were found to capture.");
        }
        let file = BackupFile {
            id: Uuid::new_v4(),
            created_at: Local::now().to_rfc3339(),
            label: label.to_string(),
            kind: "manual".into(),
            entries: entries.clone(),
            note: "Manual snapshot of the current applied tweak configuration".into(),
        };
        self.store.save_file(&file)?;
        record_activity(
            ActivityKind::Backup,
            label,
            &format!("{} tweak states captured", entries.len()),
            true,
        );
        Ok(entries.len())
    }

    pub fn restore_backup(&self, path: &std::path::Path) -> Result<usize> {
        let file = self.store.load(path)?;
        crate::backup::snapshots::validate(&file)?;
        let mut restored = 0usize;
        let mut failures = Vec::new();
        for entry in &file.entries {
            if needs_admin(&entry.action) && !self.admin {
                failures.push(format!(
                    "{}: administrator rights required",
                    entry.tweak_name
                ));
                continue;
            }
            match restore_original(&entry.action, &entry.original) {
                Ok(()) => {
                    if current_matches(&entry.action, &entry.original).unwrap_or(false) {
                        restored += 1;
                    } else {
                        failures.push(format!(
                            "{}: restore could not be verified",
                            entry.tweak_name
                        ));
                    }
                }
                Err(e) => failures.push(format!("{}: {e}", entry.tweak_name)),
            }
        }
        if restored > 0 {
            record_activity(
                ActivityKind::Restore,
                &file.label,
                &format!("{restored} of {} records restored", file.entries.len()),
                failures.is_empty(),
            );
        }
        if failures.is_empty() {
            Ok(restored)
        } else {
            bail!(
                "Restored {restored} records. Problems: {}",
                failures.join("; ")
            )
        }
    }

    /// Read the state of an applied tweak for a manual snapshot.
    pub fn applied_tweaks(&self) -> Vec<&Tweak> {
        self.tweaks
            .iter()
            .filter(|t| matches!(self.detect(t), Ok(true)))
            .collect()
    }

    pub fn category(&self, category: Category) -> Vec<&Tweak> {
        self.tweaks
            .iter()
            .filter(|t| t.category == category)
            .collect()
    }
}

pub fn needs_admin(action: &Action) -> bool {
    match action {
        Action::Registry(reg) => reg.hive != Hive::CurrentUser,
        Action::ServiceStart { .. }
        | Action::ScheduledTask { .. }
        | Action::PowerSetting { .. }
        | Action::OptionalFeature { .. } => true,
        Action::SystemParameter { .. } | Action::Capability { .. } => false,
    }
}

/// Guard against nonsensical values before they reach the registry.
pub fn validate_registry_path(path: &str) -> Result<()> {
    if path.trim().is_empty() {
        bail!("Registry path is empty");
    }
    if path.contains("..") || path.starts_with('\\') || path.starts_with('/') {
        bail!("Registry path contains an unsafe component");
    }
    if path.len() > 512 {
        bail!("Registry path is too long");
    }
    Ok(())
}

pub fn validate_value_type(value: &RegValue) -> bool {
    match value {
        RegValue::Dword(_) | RegValue::Qword(_) => true,
        RegValue::String(s) | RegValue::ExpandString(s) => s.len() <= 4096,
        RegValue::MultiString(items) => items.len() <= 64,
        RegValue::Binary(bytes) => bytes.len() <= 64 * 1024,
    }
}

#[allow(dead_code)]
fn _type_hints(_: SpiSetting, _: &inventory::ServiceInfo) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Risk;

    fn reg_tweak() -> Tweak {
        Tweak::new(
            "test",
            "Test",
            Category::Windows,
            Risk::Low,
            Action::Registry(crate::model::RegistryAction {
                hive: Hive::CurrentUser,
                path: r"Software\Skeptical\UnitTest".into(),
                name: "Value".into(),
                value: RegValue::Dword(1),
                delete: false,
            }),
        )
    }

    #[test]
    fn registry_paths_are_validated() {
        assert!(validate_registry_path(r"Software\Microsoft\Windows").is_ok());
        assert!(validate_registry_path("").is_err());
        assert!(validate_registry_path(r"\Software").is_err());
        assert!(validate_registry_path(r"Software\..\Secret").is_err());
    }

    #[test]
    fn registry_value_types_are_validated() {
        assert!(validate_value_type(&RegValue::Dword(1)));
        assert!(!validate_value_type(&RegValue::String("x".repeat(5000))));
    }

    #[test]
    fn admin_rules_match_windows_permissions() {
        assert!(!needs_admin(&reg_tweak().action));
        let mut machine = reg_tweak();
        if let Action::Registry(reg) = &mut machine.action {
            reg.hive = Hive::LocalMachine;
        }
        assert!(needs_admin(&machine.action));
        assert!(needs_admin(&Action::ServiceStart {
            service: "DiagTrack".into(),
            start: crate::model::ServiceStart::Manual,
        }));
    }

    #[test]
    fn applying_missing_service_reports_a_failure_not_a_panic() {
        let engine = Engine::new(vec![Tweak::new(
            "missing-service",
            "Missing service",
            Category::Services,
            Risk::Low,
            Action::ServiceStart {
                service: "SkepticalDoesNotExist123".into(),
                start: crate::model::ServiceStart::Manual,
            },
        )])
        .expect("engine");
        let outcome = engine.apply(&engine.tweaks()[0]);
        assert!(!outcome.success);
    }
}
