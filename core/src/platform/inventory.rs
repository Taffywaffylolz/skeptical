//! Rich, read-only Windows inventory used by the application pages.
//!
//! All data comes from Windows itself: the registry, Service Control Manager
//! data, Task Scheduler, CIM and the documented DISM/powercfg interfaces.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::model::Hive;
use crate::model::ServiceStart;
use crate::platform::{registry, win};
use crate::util::{dir_size_limited, powershell, run_capture, run_hidden};

fn json_rows<T: for<'de> Deserialize<'de>>(script: &str) -> Result<Vec<T>> {
    let raw = powershell(&format!(
        "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); {script} | ConvertTo-Json -Compress -Depth 4"
    ))?;
    let raw = raw.trim_start_matches('\u{feff}').trim();
    if raw.is_empty() || raw == "null" {
        return Ok(Vec::new());
    }
    let value: serde_json::Value = serde_json::from_str(raw).with_context(|| {
        format!(
            "parse Windows inventory JSON: {}",
            &raw[..raw.len().min(200)]
        )
    })?;
    match value {
        serde_json::Value::Array(items) => items
            .into_iter()
            .map(|item| serde_json::from_value(item).context("decode inventory row"))
            .collect(),
        other => Ok(vec![
            serde_json::from_value(other).context("decode inventory row")?
        ]),
    }
}

// ---------------------------------------------------------------------------
// Services
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServiceInfo {
    pub name: String,
    pub display_name: String,
    pub description: String,
    pub state: String,
    pub start_raw: u32,
    pub path: String,
    pub can_edit: bool,
}

impl ServiceInfo {
    pub fn start_label(&self) -> &'static str {
        ServiceStart::from_raw(self.start_raw)
            .map(ServiceStart::label)
            .unwrap_or("Unknown")
    }
}

#[derive(Deserialize)]
struct RawService {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "DisplayName", default, deserialize_with = "nullable_string")]
    display_name: String,
    #[serde(rename = "Description", default, deserialize_with = "nullable_string")]
    description: String,
    #[serde(rename = "State", default, deserialize_with = "nullable_string")]
    state: String,
    #[serde(rename = "PathName", default, deserialize_with = "nullable_string")]
    path: String,
}

/// CIM returns null for services that have no description or executable path.
fn nullable_string<'de, D>(deserializer: D) -> std::result::Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_default())
}

pub fn services() -> Result<Vec<ServiceInfo>> {
    // Listing is useful even when the start-type map cannot be read. Start
    // modes are then reported as unknown instead of failing the whole page.
    let starts = match win::service_starts() {
        Ok(map) => map,
        Err(error) => {
            tracing::warn!("service start types unavailable: {error}");
            Default::default()
        }
    };
    let raw: Vec<RawService> = json_rows(
        "Get-CimInstance -ClassName Win32_Service -ErrorAction Stop | Select-Object Name,DisplayName,Description,State,PathName",
    )?;
    let mut out: Vec<ServiceInfo> = raw
        .into_iter()
        .map(|row| ServiceInfo {
            start_raw: starts.get(&row.name).copied().unwrap_or(3),
            // Start-mode changes require administrator rights. Do not show
            // enabled controls that the Service Control Manager will reject.
            can_edit: starts.contains_key(&row.name) && win::is_admin(),
            name: row.name,
            display_name: if row.display_name.trim().is_empty() {
                String::from("Windows service")
            } else {
                row.display_name
            },
            description: row.description.trim().to_string(),
            state: row.state,
            path: row.path,
        })
        .collect();
    out.sort_by(|a, b| {
        a.display_name
            .to_lowercase()
            .cmp(&b.display_name.to_lowercase())
    });
    Ok(out)
}

// ---------------------------------------------------------------------------
// Startup entries
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StartupEntry {
    pub name: String,
    pub command: String,
    pub location: String,
    pub kind: String,
    pub enabled: bool,
    pub hive: String,
    pub key: String,
    pub approved_key: String,
    pub file_path: String,
}

const RUN_KEYS: [(&str, &str); 3] = [
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
    (
        "HKLM",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    ),
];

fn approved_for(hive: &str) -> (String, String) {
    if hive == "HKCU" {
        (
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run".into(),
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder"
                .into(),
        )
    } else {
        (
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run".into(),
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder"
                .into(),
        )
    }
}

fn approved_state(hive: Hive, key: &str, name: &str) -> bool {
    match registry::read(hive, key, name) {
        Ok(Some(crate::model::RegValue::Binary(bytes))) => {
            bytes.first().map(|b| b & 1 == 0).unwrap_or(true)
        }
        _ => true,
    }
}

pub fn startup_entries() -> Vec<StartupEntry> {
    let mut out = Vec::new();
    for (hive_name, key) in RUN_KEYS {
        let hive = if hive_name == "HKCU" {
            Hive::CurrentUser
        } else {
            Hive::LocalMachine
        };
        let (approved_run, _) = approved_for(hive_name);
        if let Ok(values) = registry::values(hive, key) {
            for (name, value) in values {
                let command = match value {
                    crate::model::RegValue::String(v) | crate::model::RegValue::ExpandString(v) => {
                        v
                    }
                    other => other.describe(),
                };
                out.push(StartupEntry {
                    enabled: approved_state(hive, &approved_run, &name),
                    name,
                    command,
                    location: format!("{hive_name}\\...\\Run"),
                    kind: "registry".into(),
                    hive: hive_name.into(),
                    key: key.into(),
                    approved_key: approved_run.clone(),
                    file_path: String::new(),
                });
            }
        }
    }

    let folders = [
        (
            "HKCU",
            std::env::var("APPDATA")
                .ok()
                .map(|base| format!(r"{base}\Microsoft\Windows\Start Menu\Programs\Startup")),
        ),
        (
            "HKLM",
            std::env::var("PROGRAMDATA")
                .ok()
                .map(|base| format!(r"{base}\Microsoft\Windows\Start Menu\Programs\Startup")),
        ),
    ];
    for (hive_name, folder) in folders {
        let Some(folder) = folder else { continue };
        let (_, approved_folder) = approved_for(hive_name);
        let hive = if hive_name == "HKCU" {
            Hive::CurrentUser
        } else {
            Hive::LocalMachine
        };
        if let Ok(entries) = std::fs::read_dir(&folder) {
            for entry in entries.flatten() {
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().to_string();
                if name.eq_ignore_ascii_case("desktop.ini") {
                    continue;
                }
                out.push(StartupEntry {
                    enabled: approved_state(hive, &approved_folder, &name),
                    name,
                    command: path.to_string_lossy().to_string(),
                    location: folder.clone(),
                    kind: "folder".into(),
                    hive: hive_name.into(),
                    key: String::new(),
                    approved_key: approved_folder.clone(),
                    file_path: path.to_string_lossy().to_string(),
                });
            }
        }
    }
    out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    out
}

fn startup_approved_bytes(enabled: bool) -> Vec<u8> {
    let mut bytes = vec![0u8; 12];
    bytes[0] = if enabled { 2 } else { 3 };
    if !enabled {
        // Windows uses the current timestamp in the remaining bytes for disabled entries.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();
        let filetime = (now * 10_000_000.0) as u64 + 116_444_736_000_000_000;
        bytes[4..12].copy_from_slice(&filetime.to_le_bytes());
    }
    bytes
}

pub fn set_startup_enabled(entry: &StartupEntry, enabled: bool) -> Result<()> {
    let hive = if entry.hive == "HKCU" {
        Hive::CurrentUser
    } else {
        Hive::LocalMachine
    };
    registry::write(
        hive,
        &entry.approved_key,
        &entry.name,
        &crate::model::RegValue::Binary(startup_approved_bytes(enabled)),
    )
}

pub fn startup_enabled_now(entry: &StartupEntry) -> bool {
    let hive = if entry.hive == "HKCU" {
        Hive::CurrentUser
    } else {
        Hive::LocalMachine
    };
    approved_state(hive, &entry.approved_key, &entry.name)
}

// ---------------------------------------------------------------------------
// Scheduled tasks
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TaskInfo {
    pub path: String,
    pub name: String,
    pub folder: String,
    pub enabled: bool,
    pub state: String,
    pub description: String,
    pub author: String,
}

#[derive(Deserialize)]
struct RawTask {
    #[serde(rename = "TaskPath", default)]
    task_path: String,
    #[serde(rename = "TaskName", default)]
    task_name: String,
    #[serde(rename = "State", default)]
    state: String,
    #[serde(rename = "Description", default)]
    description: String,
    #[serde(rename = "Author", default)]
    author: String,
}

pub fn scheduled_tasks() -> Result<Vec<TaskInfo>> {
    let raw: Vec<RawTask> = json_rows(
        "Get-ScheduledTask -ErrorAction SilentlyContinue | Select-Object TaskPath,TaskName,State,Description,Author",
    )?;
    let mut out: Vec<TaskInfo> = raw
        .into_iter()
        .map(|row| TaskInfo {
            path: format!("{}{}", row.task_path, row.task_name),
            name: row.task_name,
            folder: row.task_path,
            enabled: !row.state.eq_ignore_ascii_case("Disabled"),
            state: row.state,
            description: row.description,
            author: row.author,
        })
        .collect();
    out.sort_by(|a, b| a.path.to_lowercase().cmp(&b.path.to_lowercase()));
    Ok(out)
}

// ---------------------------------------------------------------------------
// Applications (Appx + classic uninstall entries)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AppxPackage {
    pub name: String,
    pub package_full_name: String,
    pub publisher: String,
    pub version: String,
    pub install_location: String,
    pub is_framework: bool,
    pub is_system: bool,
}

#[derive(Deserialize)]
struct RawAppx {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "PackageFullName")]
    package_full_name: String,
    #[serde(rename = "Publisher", default)]
    publisher: String,
    #[serde(rename = "Version", default)]
    version: String,
    #[serde(rename = "InstallLocation", default)]
    install_location: String,
    #[serde(rename = "IsFramework", default)]
    is_framework: bool,
    #[serde(rename = "SignatureKind", default)]
    signature_kind: String,
}

pub fn appx_packages() -> Result<Vec<AppxPackage>> {
    let raw: Vec<RawAppx> = json_rows(
        "Get-AppxPackage -ErrorAction SilentlyContinue | Select-Object Name,PackageFullName,Publisher,Version,InstallLocation,IsFramework,SignatureKind",
    )?;
    let mut out: Vec<AppxPackage> = raw
        .into_iter()
        .map(|row| AppxPackage {
            is_system: row.signature_kind.eq_ignore_ascii_case("System"),
            name: row.name,
            package_full_name: row.package_full_name,
            publisher: row.publisher,
            version: row.version,
            install_location: row.install_location,
            is_framework: row.is_framework,
        })
        .filter(|p| !p.is_system)
        .collect();
    out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    out.dedup_by(|a, b| a.package_full_name == b.package_full_name);
    Ok(out)
}

pub fn remove_appx(package_full_name: &str) -> Result<()> {
    if !package_full_name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "._-~".contains(c))
    {
        bail!("The package identifier contains unsupported characters");
    }
    let script = format!(
        "Remove-AppxPackage -Package '{}' -ErrorAction Stop",
        package_full_name.replace('\'', "")
    );
    powershell(&script).context("remove packaged application")?;
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstalledApp {
    pub name: String,
    pub publisher: String,
    pub version: String,
    pub uninstall: String,
    pub location: String,
}

const UNINSTALL_KEYS: [(&str, &str); 3] = [
    (
        "HKLM",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    ),
    (
        "HKLM",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    ),
    (
        "HKCU",
        r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
    ),
];

pub fn installed_apps() -> Vec<InstalledApp> {
    let mut out = Vec::new();
    for (hive_name, base) in UNINSTALL_KEYS {
        let hive = if hive_name == "HKCU" {
            Hive::CurrentUser
        } else {
            Hive::LocalMachine
        };
        for sub in registry::subkeys(hive, base).unwrap_or_default() {
            let path = format!(r"{base}\{sub}");
            let Some(name) = registry::read_string(hive, &path, "DisplayName")
                .ok()
                .flatten()
            else {
                continue;
            };
            if name.trim().is_empty() {
                continue;
            }
            let uninstall = uninstall_string(
                registry::read_string(hive, &path, "QuietUninstallString")
                    .ok()
                    .flatten(),
                registry::read_string(hive, &path, "UninstallString")
                    .ok()
                    .flatten(),
            );
            out.push(InstalledApp {
                name,
                publisher: registry::read_string(hive, &path, "Publisher")
                    .ok()
                    .flatten()
                    .unwrap_or_default(),
                version: registry::read_string(hive, &path, "DisplayVersion")
                    .ok()
                    .flatten()
                    .unwrap_or_default(),
                uninstall,
                location: registry::read_string(hive, &path, "InstallLocation")
                    .ok()
                    .flatten()
                    .unwrap_or_default(),
            });
        }
    }
    out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    out.dedup_by(|a, b| a.name.eq_ignore_ascii_case(&b.name));
    out
}

/// The uninstall command is only launched for a user-confirmed, exact application.
pub fn run_uninstaller(command: &str) -> Result<()> {
    if command.trim().is_empty() {
        bail!("This application does not publish an uninstall command");
    }
    if command.contains("msiexec") {
        let product_code = command
            .split(|c: char| c == '{')
            .nth(1)
            .and_then(|rest| rest.split('}').next())
            .unwrap_or_default();
        if product_code.is_empty() {
            bail!("The uninstall command has no Microsoft Installer product code");
        }
        run_capture(
            "msiexec.exe",
            &["/x", &format!("{{{product_code}}}"), "/qb"],
        )?;
        return Ok(());
    }
    // Classic registry uninstall strings are command lines. Split the executable
    // from its arguments without invoking a shell.
    let (program, args) = split_command_line(command);
    if program.is_empty() {
        bail!("The uninstall command is malformed");
    }
    let args_ref: Vec<&str> = args.iter().map(String::as_str).collect();
    run_hidden(&program, &args_ref).context("start application uninstaller")?;
    Ok(())
}

fn uninstall_string(quiet: Option<String>, normal: Option<String>) -> String {
    match (quiet, normal) {
        (Some(q), _) if !q.trim().is_empty() => q,
        (_, Some(n)) => n,
        _ => String::new(),
    }
}

fn split_command_line(command: &str) -> (String, Vec<String>) {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    for c in command.chars() {
        match c {
            '"' => quoted = !quoted,
            ' ' if !quoted => {
                if !current.is_empty() {
                    parts.push(std::mem::take(&mut current));
                }
            }
            _ => current.push(c),
        }
    }
    if !current.is_empty() {
        parts.push(current);
    }
    let program = parts.first().cloned().unwrap_or_default();
    (program, parts.into_iter().skip(1).collect())
}

// ---------------------------------------------------------------------------
// Network
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NetworkAdapter {
    pub name: String,
    pub description: String,
    pub status: String,
    pub speed: String,
    pub mac: String,
    pub dns: String,
    pub ipv4: String,
    pub is_wifi: bool,
}

#[derive(Deserialize)]
struct RawAdapter {
    #[serde(rename = "Name", default)]
    name: String,
    #[serde(rename = "InterfaceDescription", default)]
    description: String,
    #[serde(rename = "Status", default)]
    status: String,
    #[serde(rename = "LinkSpeed", default)]
    speed: String,
    #[serde(rename = "MacAddress", default)]
    mac: String,
    #[serde(rename = "Dns", default)]
    dns: String,
    #[serde(rename = "IPv4", default)]
    ipv4: String,
}

pub fn network_adapters() -> Result<Vec<NetworkAdapter>> {
    let script = r#"
$dns = Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue
$ips = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue
Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object {
  $n = $_
  $d = ($dns | Where-Object { $_.InterfaceIndex -eq $n.ifIndex } | Select-Object -First 1).ServerAddresses -join ', '
  $ip = ($ips | Where-Object { $_.InterfaceIndex -eq $n.ifIndex } | Select-Object -First 1).IPAddress
  [pscustomobject]@{ Name=$n.Name; InterfaceDescription=$n.InterfaceDescription; Status=[string]$n.Status; LinkSpeed=$n.LinkSpeed; MacAddress=$n.MacAddress; Dns=$d; IPv4=$ip; IsWifi=($n.PhysicalMediaType -match '802.11') }
}"#;
    let raw: Vec<RawAdapter> = json_rows(script)?;
    Ok(raw
        .into_iter()
        .map(|row| NetworkAdapter {
            name: row.name,
            description: row.description,
            status: row.status,
            speed: row.speed,
            mac: row.mac,
            dns: row.dns,
            ipv4: row.ipv4,
            is_wifi: false,
        })
        .collect())
}

pub fn set_dns(adapter: &str, servers: &[&str]) -> Result<()> {
    if !win::is_admin() {
        bail!("Administrator rights are required to change DNS servers");
    }
    let list = servers
        .iter()
        .map(|s| format!("'{s}'"))
        .collect::<Vec<_>>()
        .join(",");
    let script = format!(
        "Set-DnsClientServerAddress -InterfaceAlias '{}' -ServerAddresses @({list}) -ErrorAction Stop",
        adapter.replace('\'', "''")
    );
    powershell(&script).context("set DNS servers")?;
    Ok(())
}

pub fn proxy_state() -> String {
    let enabled = registry::read_dword(
        Hive::CurrentUser,
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        "ProxyEnable",
    )
    .ok()
    .flatten()
    .unwrap_or(0)
        != 0;
    let server = registry::read_string(
        Hive::CurrentUser,
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        "ProxyServer",
    )
    .ok()
    .flatten()
    .unwrap_or_default();
    if enabled {
        format!("Enabled ({server})")
    } else {
        "Direct connection (no proxy)".to_string()
    }
}

// ---------------------------------------------------------------------------
// Storage and cleanup
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DriveInfo {
    pub letter: String,
    pub label: String,
    pub total: u64,
    pub free: u64,
    pub filesystem: String,
    pub is_ssd: bool,
    pub trim: String,
}

pub fn drives() -> Vec<DriveInfo> {
    use sysinfo::{DiskKind, Disks};
    let Ok(disks) = Disks::new_with_refreshed_list() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for disk in &disks {
        let mount = disk.mount_point().to_string_lossy().to_string();
        let letter = mount.trim_end_matches('\\').to_string();
        if letter.is_empty() {
            continue;
        }
        let is_ssd = matches!(disk.kind(), DiskKind::SSD);
        let trim = if is_ssd {
            query_trim_status(&letter)
        } else {
            "Not applicable (HDD)".to_string()
        };
        out.push(DriveInfo {
            letter: letter.clone(),
            label: disk.name().to_string_lossy().to_string(),
            total: disk.total_space(),
            free: disk.available_space(),
            filesystem: disk.file_system().to_string_lossy().to_string(),
            is_ssd,
            trim,
        });
    }
    out
}

fn query_trim_status(letter: &str) -> String {
    let out = run_hidden("fsutil.exe", &["behavior", "query", "DisableDeleteNotify"]);
    match out {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout);
            for token in text.split_whitespace() {
                if token == "0" || token == "1" {
                    return if token == "0" {
                        format!("{letter}: TRIM enabled")
                    } else {
                        format!("{letter}: TRIM disabled")
                    };
                }
            }
            "TRIM status unavailable".into()
        }
        _ => "TRIM status requires administrator rights".into(),
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CleanupTarget {
    pub id: String,
    pub name: String,
    pub description: String,
    pub path: String,
    pub bytes: u64,
    pub safe: bool,
}

pub fn cleanup_targets() -> Vec<CleanupTarget> {
    let temp = std::env::var("TEMP").unwrap_or_else(|_| r"C:\Windows\Temp".into());
    let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let specs: Vec<(&str, &str, &str, String, bool)> = vec![
        (
            "user-temp",
            "User temporary files",
            "Files in your personal temporary folder. Open programs can recreate them.",
            temp,
            true,
        ),
        (
            "windows-temp",
            "Windows temporary files",
            "Temporary files written by Windows components.",
            r"C:\Windows\Temp".into(),
            true,
        ),
        (
            "update-cache",
            "Windows Update download cache",
            "Downloaded update payloads that Windows no longer needs.",
            r"C:\Windows\SoftwareDistribution\Download".into(),
            true,
        ),
        (
            "delivery-optimization",
            "Delivery Optimisation cache",
            "Windows Update peer-to-peer content cache.",
            r"C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization".into(),
            true,
        ),
        (
            "directx-shaders",
            "DirectX shader cache",
            "Compiled shader cache. Games rebuild it on first launch.",
            format!(r"{local}\D3DSCache"),
            true,
        ),
        (
            "recycle-bin",
            "Recycle Bin",
            "Items you deleted, until the Recycle Bin is emptied. This cannot be undone.",
            "Recycle Bin".into(),
            false,
        ),
        (
            "thumbnail-cache",
            "Explorer thumbnail cache",
            "Cached thumbnails. Explorer recreates them when needed.",
            format!(r"{local}\Microsoft\Windows\Explorer"),
            true,
        ),
        (
            "crash-dumps",
            "Windows error reports",
            "Crash reports queued for Microsoft. Does not include local error logs.",
            format!(r"{local}\CrashDumps"),
            true,
        ),
        (
            "font-cache",
            "Font cache",
            "Rebuildable font cache used by the graphics stack.",
            r"C:\Windows\ServiceProfiles\LocalService\AppData\Local\FontCache".into(),
            true,
        ),
    ];
    let deadline = Instant::now() + Duration::from_secs(4);
    specs
        .into_iter()
        .filter(|(_, _, _, path, _)| !path.is_empty())
        .map(|(id, name, description, path, safe)| CleanupTarget {
            id: id.into(),
            name: name.into(),
            description: description.into(),
            bytes: dir_size_limited(&PathBuf::from(&path), deadline),
            path,
            safe,
        })
        .collect()
}

/// Delete the contents of a known cache directory. Never follows reparse
/// points and never touches a path outside the allow-list.
pub fn clean_target(id: &str) -> Result<u64> {
    if id == "recycle-bin" {
        empty_recycle_bin()?;
        return Ok(0);
    }
    let targets = cleanup_targets();
    let target = targets
        .iter()
        .find(|t| t.id == id)
        .ok_or_else(|| anyhow::anyhow!("Unknown cleanup target"))?;
    let root = PathBuf::from(&target.path);
    if !root.exists() {
        return Ok(0);
    }
    let mut removed = 0u64;
    remove_contents(&root, &mut removed, 0)?;
    Ok(removed)
}

fn remove_contents(dir: &std::path::Path, removed: &mut u64, depth: u32) -> Result<()> {
    if depth > 8 {
        return Ok(());
    }
    let entries = std::fs::read_dir(dir)?;
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            let _ = remove_contents(&path, removed, depth + 1);
            let _ = std::fs::remove_dir(&path);
        } else if std::fs::remove_file(&path).is_ok() {
            *removed += meta.len();
        }
    }
    Ok(())
}

pub fn empty_recycle_bin() -> Result<()> {
    powershell("Clear-RecycleBin -Force -ErrorAction SilentlyContinue")?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Drivers, devices, events
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DriverInfo {
    pub device: String,
    pub class: String,
    pub manufacturer: String,
    pub version: String,
    pub date: String,
    pub status: String,
}

#[derive(Deserialize)]
struct RawDriver {
    #[serde(rename = "DeviceName", default)]
    device: String,
    #[serde(rename = "DeviceClass", default)]
    class: String,
    #[serde(rename = "Manufacturer", default)]
    manufacturer: String,
    #[serde(rename = "DriverVersion", default)]
    version: String,
    #[serde(rename = "DriverDate", default)]
    date: String,
    #[serde(rename = "Status", default)]
    status: String,
}

pub fn drivers() -> Result<Vec<DriverInfo>> {
    let raw: Vec<RawDriver> = json_rows(
        r#"Get-CimInstance Win32_PnPSignedDriver -ErrorAction SilentlyContinue | Where-Object { $_.DeviceName } | ForEach-Object { [pscustomobject]@{ DeviceName=$_.DeviceName; DeviceClass=$_.DeviceClass; Manufacturer=$_.Manufacturer; DriverVersion=$_.DriverVersion; DriverDate=if ($_.DriverDate) { $_.DriverDate.ToString('yyyy-MM-dd') } else { '' }; Status=[string]$_.Status } }"#,
    )?;
    let mut out: Vec<DriverInfo> = raw
        .into_iter()
        .filter(|d| !d.device.trim().is_empty())
        .map(|row| DriverInfo {
            device: row.device,
            class: row.class,
            manufacturer: row.manufacturer,
            version: row.version,
            date: row.date,
            status: if row.status.is_empty() {
                "Unknown".into()
            } else {
                row.status
            },
        })
        .collect();
    out.sort_by(|a, b| a.device.to_lowercase().cmp(&b.device.to_lowercase()));
    out.dedup_by(|a, b| a.device.eq_ignore_ascii_case(&b.device));
    Ok(out)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EventInfo {
    pub time: String,
    pub source: String,
    pub id: i64,
    pub level: String,
    pub message: String,
}

#[derive(Deserialize)]
struct RawEvent {
    #[serde(rename = "Time", default)]
    time: String,
    #[serde(rename = "Source", default)]
    source: String,
    #[serde(rename = "Id", default)]
    id: i64,
    #[serde(rename = "Level", default)]
    level: String,
    #[serde(rename = "Message", default)]
    message: String,
}

pub fn recent_errors() -> Result<Vec<EventInfo>> {
    let raw: Vec<RawEvent> = json_rows(
        r#"Get-WinEvent -FilterHashtable @{LogName='System';Level=1,2} -MaxEvents 20 -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Time=$_.TimeCreated.ToString('yyyy-MM-dd HH:mm'); Source=$_.ProviderName; Id=$_.Id; Level=[string]$_.LevelDisplayName; Message=($_.Message -split "`n" | Select-Object -First 1) } }"#,
    )?;
    Ok(raw
        .into_iter()
        .map(|r| EventInfo {
            time: r.time,
            source: r.source,
            id: r.id,
            level: r.level,
            message: r.message,
        })
        .collect())
}

pub fn pending_updates_count() -> Result<u32> {
    let out = run_capture(
        "powershell.exe",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher().Search('IsInstalled=0 and IsHidden=0').Updates.Count",
        ],
    )?;
    Ok(out.trim().parse().unwrap_or(0))
}

// ---------------------------------------------------------------------------
// Game discovery
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GameInfo {
    pub name: String,
    pub path: String,
    pub source: String,
}

/// Steam libraries from the documented `libraryfolders.vdf` manifest.
pub fn steam_games() -> Vec<GameInfo> {
    let mut games = Vec::new();
    let Some(program_files) = std::env::var_os("PROGRAMFILES(X86)") else {
        return games;
    };
    let steam = PathBuf::from(program_files).join("Steam");
    let libraries_file = steam.join("steamapps").join("libraryfolders.vdf");
    let Ok(text) = std::fs::read_to_string(&libraries_file) else {
        return games;
    };
    let mut libraries = vec![steam];
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("\"path\"") {
            if let Some(value) = rest.split('"').filter(|s| !s.is_empty()).last() {
                let path = PathBuf::from(value.replace("\\\\", "\\"));
                if path.exists() {
                    libraries.push(path);
                }
            }
        }
    }
    for library in libraries {
        let apps = library.join("steamapps");
        let Ok(entries) = std::fs::read_dir(&apps) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.starts_with("appmanifest_") || !name.ends_with(".acf") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(entry.path()) else {
                continue;
            };
            let mut game_name = String::new();
            let mut install_dir = String::new();
            for line in text.lines() {
                let line = line.trim();
                if let Some(v) = line.strip_prefix("\"name\"") {
                    game_name = v.trim().trim_matches('"').to_string();
                }
                if let Some(v) = line.strip_prefix("\"installdir\"") {
                    install_dir = v.trim().trim_matches('"').to_string();
                }
            }
            if !game_name.is_empty() {
                games.push(GameInfo {
                    name: game_name,
                    path: apps
                        .join("common")
                        .join(install_dir)
                        .to_string_lossy()
                        .to_string(),
                    source: "Steam".into(),
                });
            }
        }
    }
    games.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    games.dedup_by(|a, b| a.name.eq_ignore_ascii_case(&b.name));
    games
}

// ---------------------------------------------------------------------------
// Temperature and GPU utilisation
// ---------------------------------------------------------------------------

pub fn temperature_summary() -> Option<String> {
    use sysinfo::Components;
    let components = Components::new_with_refreshed_list().ok()?;
    let hottest = components
        .iter()
        .filter_map(|c| c.temperature())
        .filter(|t| t.is_finite() && *t > 0.0)
        .fold(f32::MIN, f32::max);
    if hottest > f32::MIN {
        Some(format!("{hottest:.0} °C"))
    } else {
        None
    }
}

pub fn gpu_utilisation() -> Option<f64> {
    #[derive(Deserialize)]
    struct GpuCounter {
        #[serde(rename = "Name", default)]
        name: String,
        #[serde(rename = "UtilizationPercentage", default)]
        usage: f64,
    }
    let raw = powershell(
        "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false); Get-CimInstance Win32_PerfFormattedData_GPUPerformanceCounters_GPUEngine -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'engtype_3D' } | Measure-Object -Property UtilizationPercentage -Sum | Select-Object -ExpandProperty Sum",
    )
    .ok()?;
    let usage: f64 = raw.trim().parse().ok()?;
    if usage.is_finite() {
        Some(usage.clamp(0.0, 100.0))
    } else {
        Some(0.0)
    }
}

#[cfg(all(test, windows))]
mod tests {
    #[test]
    fn service_inventory_lists_local_services() {
        let services = super::services().expect("service inventory should be readable");
        assert!(
            !services.is_empty(),
            "Windows should expose at least one service"
        );
        assert!(
            services.iter().any(|s| s.start_label() != "Unknown"),
            "at least some service start modes should be readable"
        );
    }
}

fn _noop(_: Hive) {}
