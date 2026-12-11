//! Small helpers shared by the engine and the UI.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

use anyhow::{anyhow, Context, Result};

/// `%APPDATA%\Skeptical` (roaming, so backups follow the user profile).
pub fn data_dir() -> Result<PathBuf> {
    let base = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .ok_or_else(|| anyhow!("APPDATA is not set"))?;
    let dir = base.join("Skeptical");
    std::fs::create_dir_all(&dir).context("create Skeptical data directory")?;
    Ok(dir)
}

pub fn backups_dir() -> Result<PathBuf> {
    let dir = data_dir()?.join("backups");
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

pub fn logs_dir() -> Result<PathBuf> {
    let dir = data_dir()?.join("logs");
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

pub fn activity_path() -> Result<PathBuf> {
    let dir = data_dir()?;
    let path = dir.join("activity.json");
    Ok(path)
}

/// Write JSON through a temporary file so a crash cannot leave a truncated file.
pub fn write_json_atomic<T: serde::Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    let data = serde_json::to_vec_pretty(value)?;
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

pub fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    let data = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    Ok(serde_json::from_slice(&data)?)
}

/// Run a command without showing a console window.
pub fn run_hidden(program: &str, args: &[&str]) -> Result<Output> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.output()
        .with_context(|| format!("failed to start {program}"))
}

/// Run a command and return trimmed stdout, failing on a non-zero exit.
pub fn run_capture(program: &str, args: &[&str]) -> Result<String> {
    let out = run_hidden(program, args)?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let hint = if err.trim().is_empty() {
            format!("exit code {:?}", out.status.code())
        } else {
            err.trim().to_string()
        };
        return Err(anyhow!("{program} failed: {hint}"));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// PowerShell is only used to *read* rich hardware and Windows inventory. All
/// modifications use dedicated Windows APIs, service control or documented settings.
pub fn powershell(script: &str) -> Result<String> {
    let out = run_hidden(
        "powershell.exe",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ],
    )?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(anyhow!("Windows inventory query failed: {}", err.trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub fn command_exists(name: &str) -> bool {
    let Ok(out) = run_hidden("where.exe", &[name]) else {
        return false;
    };
    out.status.success()
}

pub fn now_rfc3339() -> String {
    chrono::Local::now().to_rfc3339()
}

pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{} {}", bytes, UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Parse human readable sizes produced by PowerShell (e.g. "1.25 GB").
pub fn parse_size(text: &str) -> Option<u64> {
    let text = text.trim().replace(',', "");
    let mut parts = text.split_whitespace();
    let number: f64 = parts.next()?.parse().ok()?;
    let unit = parts.next().unwrap_or("B").to_uppercase();
    let factor = match unit.as_str() {
        "B" | "BYTES" => 1.0,
        "KB" => 1024.0,
        "MB" => 1024.0 * 1024.0,
        "GB" => 1024.0 * 1024.0 * 1024.0,
        "TB" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    Some((number * factor) as u64)
}

/// Recursive directory size, with a hard deadline so it can never freeze the UI.
pub fn dir_size_limited(path: &Path, deadline: std::time::Instant) -> u64 {
    if std::time::Instant::now() > deadline {
        return 0;
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        return meta.len();
    }
    let mut total: u64 = 0;
    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten() {
            if std::time::Instant::now() > deadline {
                break;
            }
            total = total.saturating_add(dir_size_limited(&entry.path(), deadline));
        }
    }
    total
}

pub const DEFAULT_DEADLINE: Duration = Duration::from_secs(4);

/// Expand `%VAR%` in a registry string.
pub fn expand_env(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if let Some(end) = input[i + 1..].find('%') {
                let var = &input[i + 1..i + 1 + end];
                if let Ok(value) = std::env::var(var) {
                    out.push_str(&value);
                    i += end + 2;
                    continue;
                }
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_are_human_readable() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1536), "1.5 KB");
        assert_eq!(format_bytes(5 * 1024 * 1024 * 1024), "5.0 GB");
    }

    #[test]
    fn directory_size_handles_missing_paths() {
        assert_eq!(
            dir_size_limited(
                Path::new("Z:\\definitely-not-here"),
                std::time::Instant::now()
            ),
            0
        );
    }

    #[test]
    fn env_expansion_leaves_unknown_vars() {
        std::env::set_var("SKEPTICAL_TEST_VAR", "yes");
        assert_eq!(expand_env("%SKEPTICAL_TEST_VAR%/x"), "yes/x");
        assert_eq!(
            expand_env("%NOT_SET_ANYWHERE_123%"),
            "%NOT_SET_ANYWHERE_123%"
        );
    }
}
