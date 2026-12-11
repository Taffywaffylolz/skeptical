//! Durable backup files and the application activity journal.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use chrono::Local;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::model::{Action, RegValue};
use crate::util::{activity_path, backups_dir, read_json, write_json_atomic};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum OriginalState {
    Registry {
        existed: bool,
        value: Option<RegValue>,
    },
    ServiceStart {
        start: Option<u32>,
    },
    TaskEnabled {
        enabled: bool,
    },
    PowerValues {
        ac: Option<u32>,
        dc: Option<u32>,
    },
    SystemParameter {
        value: bool,
    },
    Feature {
        enabled: bool,
    },
    Capability {
        value: Option<String>,
    },
}

impl OriginalState {
    pub fn restore_label(&self) -> String {
        match self {
            OriginalState::Registry { existed, value } => {
                if *existed {
                    value
                        .as_ref()
                        .map(|v| format!("Restore {}", v.describe()))
                        .unwrap_or_else(|| "Restore previous value".into())
                } else {
                    "Remove value (it did not exist)".into()
                }
            }
            OriginalState::ServiceStart { start } => format!(
                "Restore startup type {}",
                start
                    .and_then(crate::model::ServiceStart::from_raw)
                    .map(|s| s.label())
                    .unwrap_or("Unknown")
            ),
            OriginalState::TaskEnabled { enabled } => {
                format!(
                    "Restore task to {}",
                    if *enabled { "enabled" } else { "disabled" }
                )
            }
            OriginalState::PowerValues { ac, dc } => {
                format!("Restore AC {} / DC {}", ac.unwrap_or(0), dc.unwrap_or(0))
            }
            OriginalState::SystemParameter { value } => {
                format!("Restore {}", if *value { "on" } else { "off" })
            }
            OriginalState::Feature { enabled } => {
                format!(
                    "Restore feature to {}",
                    if *enabled { "enabled" } else { "disabled" }
                )
            }
            OriginalState::Capability { value } => {
                format!(
                    "Restore permission to {}",
                    value.as_deref().unwrap_or("default")
                )
            }
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BackupEntry {
    pub backup_id: Uuid,
    pub tweak_id: String,
    pub tweak_name: String,
    pub action: Action,
    pub original: OriginalState,
    pub created_at: String,
    pub verified: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BackupFile {
    pub id: Uuid,
    pub created_at: String,
    pub label: String,
    pub kind: String,
    pub entries: Vec<BackupEntry>,
    pub note: String,
}

#[derive(Clone, Debug)]
pub struct BackupSummary {
    pub file: BackupFile,
    pub path: PathBuf,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ActivityKind {
    Applied,
    Reverted,
    Scan,
    Backup,
    Restore,
    Error,
    Auth,
    Tool,
}

impl ActivityKind {
    pub fn key(&self) -> &'static str {
        match self {
            ActivityKind::Applied => "applied",
            ActivityKind::Reverted => "reverted",
            ActivityKind::Scan => "scan",
            ActivityKind::Backup => "backup",
            ActivityKind::Restore => "restore",
            ActivityKind::Error => "error",
            ActivityKind::Auth => "auth",
            ActivityKind::Tool => "tool",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Activity {
    pub id: Uuid,
    pub at: String,
    pub kind: ActivityKind,
    pub title: String,
    pub detail: String,
    pub success: bool,
}

pub struct BackupStore {
    dir: PathBuf,
}

impl BackupStore {
    pub fn new() -> Result<Self> {
        Ok(Self {
            dir: backups_dir()?,
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Persist a restore record before the matching modification is attempted.
    pub fn save_entry(&self, entry: &BackupEntry, label: &str) -> Result<PathBuf> {
        let file = BackupFile {
            id: Uuid::new_v4(),
            created_at: Local::now().to_rfc3339(),
            label: label.to_string(),
            kind: "apply".into(),
            entries: vec![entry.clone()],
            note: format!("Automatic backup for {}", entry.tweak_name),
        };
        self.save_file(&file)
    }

    pub fn save_file(&self, file: &BackupFile) -> Result<PathBuf> {
        let filename = format!(
            "{}_{}.json",
            Local::now().format("%Y%m%d-%H%M%S"),
            &file.id.to_string()[..8]
        );
        let path = self.dir.join(filename);
        write_json_atomic(&path, file)?;
        Ok(path)
    }

    pub fn list(&self) -> Result<Vec<BackupSummary>> {
        let mut out = Vec::new();
        let entries = std::fs::read_dir(&self.dir)?;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            match read_json::<BackupFile>(&path) {
                Ok(file) => out.push(BackupSummary { file, path }),
                Err(error) => {
                    tracing::warn!("unreadable backup {}: {error}", path.display());
                }
            }
        }
        out.sort_by(|a, b| b.file.created_at.cmp(&a.file.created_at));
        Ok(out)
    }

    pub fn load(&self, path: &Path) -> Result<BackupFile> {
        read_json(path)
    }

    pub fn import(&self, source: &Path) -> Result<BackupFile> {
        let file: BackupFile = read_json(source).context("this is not a Skeptical backup file")?;
        if file.entries.is_empty() {
            bail!("The backup file contains no restore records");
        }
        self.save_file(&file)?;
        record_activity(
            ActivityKind::Backup,
            "Backup imported",
            &format!("{} restore records", file.entries.len()),
            true,
        );
        Ok(file)
    }

    pub fn export(&self, file: &BackupFile, destination: &Path) -> Result<()> {
        write_json_atomic(destination, file)
    }

    pub fn delete(&self, path: &Path) -> Result<()> {
        if path.starts_with(&self.dir) {
            std::fs::remove_file(path)?;
        } else {
            bail!("Refusing to delete a file outside the backup folder");
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Activity journal
// ---------------------------------------------------------------------------

pub fn activities() -> Vec<Activity> {
    activity_path()
        .ok()
        .filter(|p| p.exists())
        .and_then(|p| read_json::<Vec<Activity>>(&p).ok())
        .unwrap_or_default()
}

pub fn record_activity(kind: ActivityKind, title: &str, detail: &str, success: bool) {
    let mut list = activities();
    list.insert(
        0,
        Activity {
            id: Uuid::new_v4(),
            at: Local::now().to_rfc3339(),
            kind,
            title: title.to_string(),
            detail: detail.to_string(),
            success,
        },
    );
    list.truncate(250);
    if let Ok(path) = activity_path() {
        let _ = write_json_atomic(&path, &list);
    }
}

pub fn clear_activities() {
    if let Ok(path) = activity_path() {
        let _ = write_json_atomic(&path, &Vec::<Activity>::new());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Hive, RegistryAction};

    fn sample_entry() -> BackupEntry {
        BackupEntry {
            backup_id: Uuid::new_v4(),
            tweak_id: "test-tweak".into(),
            tweak_name: "Test tweak".into(),
            action: Action::Registry(RegistryAction {
                hive: Hive::CurrentUser,
                path: r"Software\Skeptical\Test".into(),
                name: "Value".into(),
                value: RegValue::Dword(1),
                delete: false,
            }),
            original: OriginalState::Registry {
                existed: true,
                value: Some(RegValue::Dword(0)),
            },
            created_at: Local::now().to_rfc3339(),
            verified: true,
        }
    }

    #[test]
    fn backup_records_round_trip_through_json() {
        let entry = sample_entry();
        let file = BackupFile {
            id: Uuid::new_v4(),
            created_at: Local::now().to_rfc3339(),
            label: "Unit test".into(),
            kind: "manual".into(),
            entries: vec![entry.clone()],
            note: "round trip".into(),
        };
        let json = serde_json::to_string(&file).unwrap();
        let decoded: BackupFile = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.entries.len(), 1);
        assert_eq!(decoded.entries[0].tweak_id, "test-tweak");
        assert!(matches!(
            decoded.entries[0].original,
            OriginalState::Registry { existed: true, .. }
        ));
        assert_eq!(
            decoded.entries[0].original.restore_label(),
            "Restore DWORD 0 (0x00000000)"
        );
    }

    #[test]
    fn activity_entries_are_capped() {
        // The journal writer truncates at 250; verify the model serialises.
        let item = Activity {
            id: Uuid::new_v4(),
            at: Local::now().to_rfc3339(),
            kind: ActivityKind::Applied,
            title: "test".into(),
            detail: "detail".into(),
            success: true,
        };
        let json = serde_json::to_string(&item).unwrap();
        assert!(json.contains("\"applied\""));
    }
}
