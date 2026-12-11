//! Local application preferences: favourites, UI options and backup export path.
//! Authentication tokens are not stored here; they use DPAPI storage.

use std::collections::HashSet;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use skeptical_core::util::{read_json, write_json_atomic};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub favourite_tweaks: HashSet<String>,
    pub animations: bool,
    pub notifications: bool,
    pub start_with_windows: bool,
    pub accent: String,
    pub backup_location: String,
    pub last_page: i32,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            favourite_tweaks: HashSet::new(),
            animations: true,
            notifications: true,
            start_with_windows: false,
            accent: "violet".into(),
            backup_location: String::new(),
            last_page: 0,
        }
    }
}

fn settings_path() -> PathBuf {
    let base = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("Skeptical").join("settings.json")
}

pub fn load() -> Settings {
    let path = settings_path();
    if !path.exists() {
        return Settings::default();
    }
    match read_json::<Settings>(&path) {
        Ok(mut settings) => {
            if settings.backup_location.is_empty() {
                settings.backup_location = default_backup_location();
            }
            settings
        }
        Err(error) => {
            tracing::warn!("settings could not be read: {error}");
            Settings {
                backup_location: default_backup_location(),
                ..Settings::default()
            }
        }
    }
}

pub fn save(settings: &Settings) -> anyhow::Result<()> {
    let path = settings_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    write_json_atomic(&path, settings)
}

pub fn default_backup_location() -> String {
    let base = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("Skeptical")
        .join("backups")
        .to_string_lossy()
        .to_string()
}

/// Start with Windows uses the documented per-user Run key. The entry points to
/// the current executable and is easy to remove.
pub fn is_start_with_windows() -> bool {
    use winreg::enums::HKEY_CURRENT_USER;
    winreg::RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Run")
        .and_then(|key| key.get_value::<String, _>("Skeptical"))
        .is_ok()
}

pub fn set_start_with_windows(enabled: bool) -> anyhow::Result<()> {
    use winreg::enums::{HKEY_CURRENT_USER, KEY_SET_VALUE};
    let hkcu = winreg::RegKey::predef(HKEY_CURRENT_USER);
    let key = hkcu.create_subkey_with_flags(
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        KEY_SET_VALUE,
    )?;
    let key = key.0;
    if enabled {
        let exe = std::env::current_exe()?;
        key.set_value("Skeptical", &format!("\"{}\" --minimized", exe.display()))?;
    } else {
        let _ = key.delete_value("Skeptical");
    }
    Ok(())
}
