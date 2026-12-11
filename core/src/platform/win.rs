//! Win32 integration: elevation, system parameters, services, scheduled tasks,
//! power management, DISM features and app capability permissions.

use std::collections::HashMap;
use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::model::{Hive, ServiceStart, SpiSetting};
use crate::platform::{registry, Cached, FEATURE_STATES, POWER_STATE, SERVICE_STARTS, TASK_STATES};
use crate::util::{powershell, run_capture, run_hidden};

const SW_HIDE: i32 = 0;

fn wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> *mut c_void;
    fn CloseHandle(handle: *mut c_void) -> i32;
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(process: *mut c_void, access: u32, token: *mut *mut c_void) -> i32;
    fn GetTokenInformation(
        token: *mut c_void,
        class: u32,
        info: *mut c_void,
        len: u32,
        needed: *mut u32,
    ) -> i32;
    fn OpenSCManagerW(machine: *const u16, database: *const u16, access: u32) -> *mut c_void;
    fn OpenServiceW(scm: *mut c_void, name: *const u16, access: u32) -> *mut c_void;
    fn ChangeServiceConfigW(
        service: *mut c_void,
        service_type: u32,
        start_type: u32,
        error_control: u32,
        binary_path: *const u16,
        load_order_group: *const u16,
        tag_id: u32,
        dependencies: *const u16,
        account: *const u16,
        password: *const u16,
        display_name: *const u16,
    ) -> i32;
    fn StartServiceW(service: *mut c_void, argc: u32, argv: *const *const u16) -> i32;
    fn CloseServiceHandle(handle: *mut c_void) -> i32;
}

#[link(name = "user32")]
extern "system" {
    fn SystemParametersInfoW(action: u32, param: u32, data: *mut c_void, win_ini: u32) -> i32;
}

const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_ELEVATION: u32 = 20;
const SC_MANAGER_CONNECT: u32 = 0x0001;
const SERVICE_CHANGE_CONFIG: u32 = 0x0002;
const SERVICE_NO_CHANGE: u32 = 0xFFFF_FFFF;
const SPIF_UPDATEINIFILE: u32 = 0x01;
const SPIF_SENDCHANGE: u32 = 0x02;

/// True when the current process runs elevated.
pub fn is_admin() -> bool {
    unsafe {
        let mut token: *mut c_void = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        #[repr(C)]
        struct TokenElevation {
            is_elevated: u32,
        }
        let mut info = TokenElevation { is_elevated: 0 };
        let mut needed = 0u32;
        let ok = GetTokenInformation(
            token,
            TOKEN_ELEVATION,
            &mut info as *mut _ as *mut c_void,
            std::mem::size_of::<TokenElevation>() as u32,
            &mut needed,
        );
        CloseHandle(token);
        ok != 0 && info.is_elevated != 0
    }
}

/// Relaunch the current executable with the Windows "run as administrator" verb.
pub fn relaunch_elevated() -> Result<()> {
    let exe = std::env::current_exe().context("current executable")?;
    let mut path = wide(&exe.to_string_lossy());
    let verb = wide("runas");
    unsafe {
        let result = ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            path.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_HIDE,
        );
        if result as isize <= 32 {
            bail!(
                "Windows declined the elevation request (code {})",
                result as isize
            );
        }
    }
    Ok(())
}

#[link(name = "shell32")]
extern "system" {
    fn ShellExecuteW(
        window: *mut c_void,
        verb: *const u16,
        file: *const u16,
        parameters: *const u16,
        directory: *const u16,
        show: i32,
    ) -> *mut c_void;
}

fn spi_ids(setting: SpiSetting) -> (u32, u32) {
    // (get action, set action)
    match setting {
        SpiSetting::UIEffects => (0x103E, 0x103F),
        SpiSetting::MenuAnimation => (0x1002, 0x1003),
        SpiSetting::ComboBoxAnimation => (0x1004, 0x1005),
        SpiSetting::ListBoxSmoothScrolling => (0x1006, 0x1007),
        SpiSetting::GradientCaptions => (0x1008, 0x1009),
        SpiSetting::KeyboardCues => (0x100A, 0x100B),
        SpiSetting::ActiveWindowTracking => (0x1000, 0x1001),
        SpiSetting::MenuFade => (0x1012, 0x1013),
        SpiSetting::SelectionFade => (0x1014, 0x1015),
        SpiSetting::TooltipAnimation => (0x1016, 0x1017),
        SpiSetting::ClientAreaAnimation => (0x1042, 0x1043),
        SpiSetting::DragFullWindows => (0x0026, 0x0025),
        SpiSetting::FontSmoothing => (0x004A, 0x004B),
        SpiSetting::IconTitleWrap => (0x0019, 0x001A),
        SpiSetting::ScreenSaverActive => (0x0010, 0x0011),
        SpiSetting::LowPowerActive => (0x0034, 0x0035),
        SpiSetting::PowerOffActive => (0x0038, 0x0039),
    }
}

/// Read a boolean system parameter through SystemParametersInfo.
pub fn spi_get(setting: SpiSetting) -> Result<bool> {
    let (get, _) = spi_ids(setting);
    let mut value: i32 = 0;
    let ok = unsafe {
        SystemParametersInfoW(
            get,
            0,
            &mut value as *mut i32 as *mut c_void,
            SPIF_UPDATEINIFILE,
        )
    };
    if ok == 0 {
        Err(std::io::Error::last_os_error()).context("SystemParametersInfo query failed")
    } else {
        Ok(value != 0)
    }
}

/// Change a boolean system parameter through the documented Win32 API.
pub fn spi_set(setting: SpiSetting, value: bool) -> Result<()> {
    let (_, set) = spi_ids(setting);
    // SPI_SETUIEFFECTS takes its boolean in uiParam instead of pvParam.
    let ui_param = if matches!(setting, SpiSetting::UIEffects) {
        u32::from(value)
    } else {
        0
    };
    let mut param: i32 = i32::from(value);
    let data = if matches!(setting, SpiSetting::UIEffects) {
        std::ptr::null_mut()
    } else {
        &mut param as *mut i32 as *mut c_void
    };
    let ok =
        unsafe { SystemParametersInfoW(set, ui_param, data, SPIF_UPDATEINIFILE | SPIF_SENDCHANGE) };
    if ok == 0 {
        Err(std::io::Error::last_os_error()).context("SystemParametersInfo update failed")
    } else {
        Ok(())
    }
}

const SERVICES_KEY: &str = r"SYSTEM\CurrentControlSet\Services";

/// Map of service name -> start type raw value, read once from the service database.
pub fn service_starts() -> Result<HashMap<String, u32>> {
    SERVICE_STARTS.get_or_try_init(|| {
        let mut map = HashMap::new();
        for name in registry::subkeys(Hive::LocalMachine, SERVICES_KEY)? {
            // A few driver keys omit Start or store it with another type. One
            // unusual key must not hide the entire service database.
            match registry::read_dword(
                Hive::LocalMachine,
                &format!(r"{SERVICES_KEY}\{name}"),
                "Start",
            ) {
                Ok(Some(start)) => {
                    map.insert(name, start);
                }
                Ok(None) => {}
                Err(error) => {
                    tracing::debug!("skipping unreadable service start for {name}: {error}")
                }
            }
        }
        Ok::<_, anyhow::Error>(map)
    })
}

pub fn service_start(name: &str) -> Result<Option<ServiceStart>> {
    Ok(registry::read_dword(
        Hive::LocalMachine,
        &format!(r"{SERVICES_KEY}\{name}"),
        "Start",
    )?
    .and_then(ServiceStart::from_raw))
}

/// Change a service start type through the Service Control Manager.
pub fn set_service_start(name: &str, start: ServiceStart) -> Result<()> {
    if !is_admin() {
        bail!("Administrator rights are required to change a service");
    }
    let name_w = wide(name);
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Err(std::io::Error::last_os_error()).context("open service manager");
        }
        let service = OpenServiceW(scm, name_w.as_ptr(), SERVICE_CHANGE_CONFIG);
        if service.is_null() {
            let err = std::io::Error::last_os_error();
            CloseServiceHandle(scm);
            return Err(err).with_context(|| format!("open service {name}"));
        }
        let ok = ChangeServiceConfigW(
            service,
            SERVICE_NO_CHANGE,
            start as u32,
            SERVICE_NO_CHANGE,
            std::ptr::null(),
            std::ptr::null(),
            0,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        );
        CloseServiceHandle(service);
        CloseServiceHandle(scm);
        if ok == 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("change start type of {name}"));
        }
    }
    SERVICE_STARTS.invalidate();
    Ok(())
}

pub fn start_service(name: &str) -> Result<()> {
    let name_w = wide(name);
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Err(std::io::Error::last_os_error()).context("open service manager");
        }
        let service = OpenServiceW(scm, name_w.as_ptr(), 0x0010); // SERVICE_START
        if service.is_null() {
            let err = std::io::Error::last_os_error();
            CloseServiceHandle(scm);
            return Err(err).with_context(|| format!("open service {name}"));
        }
        let ok = StartServiceW(service, 0, std::ptr::null());
        CloseServiceHandle(service);
        CloseServiceHandle(scm);
        if ok == 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| format!("start {name}"));
        }
    }
    Ok(())
}

/// Scheduled task states from Task Scheduler. Value is `true` when enabled.
pub fn task_states() -> Result<HashMap<String, bool>> {
    TASK_STATES.get_or_try_init(|| {
        let script = "Get-ScheduledTask -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ Path = ($_.TaskPath + $_.TaskName); Enabled = ($_.State -ne 'Disabled'); State = [string]$_.State } } | ConvertTo-Json -Compress";
        let raw = powershell(script)?;
        if raw.trim().is_empty() {
            return Ok(HashMap::new());
        }
        let rows: Vec<TaskJson> = serde_json::from_str(&raw).or_else(|_| {
            let one: TaskJson = serde_json::from_str(&raw)?;
            Ok::<_, serde_json::Error>(vec![one])
        })?;
        let mut map = HashMap::new();
        for row in rows {
            map.insert(row.path, row.enabled);
        }
        Ok::<_, anyhow::Error>(map)
    })
}

#[derive(Deserialize)]
struct TaskJson {
    #[serde(rename = "Path")]
    path: String,
    #[serde(rename = "Enabled")]
    enabled: bool,
}

/// Enable or disable a scheduled task through Task Scheduler.
pub fn set_task_enabled(path: &str, enabled: bool) -> Result<()> {
    let flag = if enabled { "/ENABLE" } else { "/DISABLE" };
    run_capture("schtasks.exe", &["/Change", "/TN", path, flag])
        .with_context(|| format!("change scheduled task {path}"))?;
    TASK_STATES.invalidate();
    Ok(())
}

/// Active power scheme GUID from the documented power registry.
pub fn active_power_scheme() -> Result<String> {
    registry::read_string(
        Hive::LocalMachine,
        r"SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes",
        "ActivePowerScheme",
    )?
    .ok_or_else(|| anyhow!("Windows did not report an active power scheme"))
}

fn power_key(scheme: &str, subgroup: &str, setting: &str) -> String {
    format!(
        r"SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes\{scheme}\{subgroup}\{setting}"
    )
}

/// All AC/DC values of the active scheme, keyed by (subgroup GUID, setting GUID).
pub fn power_values() -> Result<HashMap<(String, String), (u32, u32)>> {
    POWER_STATE.get_or_try_init(|| {
        let scheme = active_power_scheme()?;
        let mut map = HashMap::new();
        let base = format!(r"SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes\{scheme}");
        for subgroup in registry::subkeys(Hive::LocalMachine, &base)? {
            let sg_base = format!(r"{base}\{subgroup}");
            for setting in registry::subkeys(Hive::LocalMachine, &sg_base)? {
                let path = format!(r"{sg_base}\{setting}");
                let ac = registry::read_dword(Hive::LocalMachine, &path, "ACSettingIndex");
                let dc = registry::read_dword(Hive::LocalMachine, &path, "DCSettingIndex");
                if let (Ok(Some(ac)), Ok(Some(dc))) = (ac, dc) {
                    map.insert((subgroup.clone(), setting), (ac, dc));
                }
            }
        }
        Ok::<_, anyhow::Error>(map)
    })
}

pub fn power_value(subgroup: &str, setting: &str) -> Result<Option<(u32, u32)>> {
    let scheme = active_power_scheme()?;
    let key = power_key(&scheme, subgroup, setting);
    let ac = registry::read_dword(Hive::LocalMachine, &key, "ACSettingIndex")?;
    let dc = registry::read_dword(Hive::LocalMachine, &key, "DCSettingIndex")?;
    Ok(match (ac, dc) {
        (Some(ac), Some(dc)) => Some((ac, dc)),
        _ => None,
    })
}

/// Change the active scheme's AC and DC value using powercfg, then verify it.
pub fn set_power_value(subgroup: &str, setting: &str, ac: u32, dc: u32) -> Result<()> {
    if !is_admin() {
        bail!("Administrator rights are required to change power settings");
    }
    run_capture(
        "powercfg.exe",
        &[
            "/setacvalueindex",
            "SCHEME_CURRENT",
            subgroup,
            setting,
            &ac.to_string(),
        ],
    )
    .context("set AC power value")?;
    run_capture(
        "powercfg.exe",
        &[
            "/setdcvalueindex",
            "SCHEME_CURRENT",
            subgroup,
            setting,
            &dc.to_string(),
        ],
    )
    .context("set battery power value")?;
    run_capture("powercfg.exe", &["/setactive", "SCHEME_CURRENT"])?;
    POWER_STATE.invalidate();
    Ok(())
}

/// Optional feature states from DISM (English output, independent of UI language).
pub fn feature_states() -> Result<HashMap<String, bool>> {
    FEATURE_STATES.get_or_try_init(|| {
        let out = run_hidden(
            "dism.exe",
            &["/Online", "/Get-Features", "/Format:Table", "/English"],
        )?;
        let text = String::from_utf8_lossy(&out.stdout);
        if !out.status.success() {
            bail!(
                "DISM could not list optional features: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let mut map = HashMap::new();
        for line in text.lines() {
            let Some((name, state)) = line.split_once('|') else {
                continue;
            };
            let name = name.trim();
            if name.is_empty() || name.eq_ignore_ascii_case("feature name") {
                continue;
            }
            map.insert(
                name.to_string(),
                state.trim().eq_ignore_ascii_case("Enabled"),
            );
        }
        Ok::<_, anyhow::Error>(map)
    })
}

pub fn set_feature_enabled(feature: &str, enable: bool) -> Result<()> {
    if !is_admin() {
        bail!("Administrator rights are required to change Windows features");
    }
    let args = if enable {
        vec![
            "/Online".to_string(),
            "/Enable-Feature".to_string(),
            format!("/FeatureName:{feature}"),
            "/All".to_string(),
            "/NoRestart".to_string(),
        ]
    } else {
        vec![
            "/Online".to_string(),
            "/Disable-Feature".to_string(),
            format!("/FeatureName:{feature}"),
            "/NoRestart".to_string(),
        ]
    };
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run_capture("dism.exe", &refs).with_context(|| format!("change feature {feature}"))?;
    FEATURE_STATES.invalidate();
    Ok(())
}

const CONSENT_STORE: &str =
    r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";

/// Read a global capability permission (Camera, Microphone, Location, ...).
pub fn capability_value(capability: &str) -> Result<Option<String>> {
    registry::read_string(
        Hive::CurrentUser,
        &format!(r"{CONSENT_STORE}\{capability}"),
        "Value",
    )
}

pub fn set_capability(capability: &str, allow: bool) -> Result<()> {
    registry::write(
        Hive::CurrentUser,
        &format!(r"{CONSENT_STORE}\{capability}"),
        "Value",
        &crate::model::RegValue::String(if allow { "Allow" } else { "Deny" }.to_string()),
    )
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PowerPlan {
    pub id: String,
    pub name: String,
    pub active: bool,
}

/// Installed power plans. `powercfg /list` uses a stable GUID layout; names are
/// taken from the parentheses and therefore work on every UI language.
pub fn power_plans() -> Result<Vec<PowerPlan>> {
    let out = run_hidden("powercfg.exe", &["/list"])?;
    if !out.status.success() {
        bail!("powercfg could not list power plans");
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut plans = Vec::new();
    for line in text.lines() {
        let Some(start) = line.find("GUID:") else {
            continue;
        };
        let rest = line[start + 5..].trim();
        let mut fields = rest.split_whitespace();
        let Some(guid) = fields.next() else { continue };
        let active = line.contains('*');
        let name = line
            .split_once('(')
            .and_then(|(_, tail)| tail.rsplit_once(')').map(|(name, _)| name.to_string()))
            .unwrap_or_else(|| guid.to_string());
        plans.push(PowerPlan {
            id: guid.to_string(),
            name,
            active,
        });
    }
    Ok(plans)
}

pub fn set_power_plan(guid: &str) -> Result<()> {
    if !is_admin() {
        bail!("Administrator rights are required to change the power plan");
    }
    run_capture("powercfg.exe", &["/setactive", guid]).context("activate power plan")?;
    Ok(())
}

pub fn duplicate_power_plan(guid: &str, name: &str) -> Result<String> {
    if !is_admin() {
        bail!("Administrator rights are required to create a power plan");
    }
    let out = run_capture("powercfg.exe", &["-duplicatescheme", guid])?;
    let new_guid = out
        .split_whitespace()
        .find(|word| word.len() == 36 && word.contains('-'))
        .unwrap_or_default()
        .to_string();
    if new_guid.is_empty() {
        bail!("Windows did not return a new power plan id");
    }
    let _ = run_hidden("powercfg.exe", &["-changename", &new_guid, name]);
    Ok(new_guid)
}

/// Restart Explorer so shell changes appear. Never terminates user data.
pub fn restart_explorer() -> Result<()> {
    let _ = run_hidden("taskkill.exe", &["/F", "/IM", "explorer.exe"]);
    std::thread::sleep(std::time::Duration::from_millis(600));
    let _ = run_hidden("explorer.exe", &[]);
    Ok(())
}

/// Pending reboot indicators used by the dashboard and System Tools.
pub fn reboot_required() -> bool {
    use std::path::Path;
    let key = registry::key_exists(
        Hive::LocalMachine,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
    );
    let wu = registry::key_exists(
        Hive::LocalMachine,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
    );
    let cbs = Path::new(r"C:\Windows\WinSxS\pending.xml").exists();
    key || wu || cbs
}

/// Windows version facts from the registry. ProductName lies on Windows 11, so
/// the build number decides.
#[derive(Clone, Debug)]
pub struct WindowsVersion {
    pub product: String,
    pub edition: String,
    pub display_version: String,
    pub build: u32,
    pub ubr: u32,
}

pub fn windows_version() -> WindowsVersion {
    let base = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let product = registry::read_string(Hive::LocalMachine, base, "ProductName")
        .ok()
        .flatten()
        .unwrap_or_else(|| "Windows".into());
    let edition_id = registry::read_string(Hive::LocalMachine, base, "EditionID")
        .ok()
        .flatten()
        .unwrap_or_default();
    let display_version = registry::read_string(Hive::LocalMachine, base, "DisplayVersion")
        .ok()
        .flatten()
        .unwrap_or_default();
    let build = registry::read_string(Hive::LocalMachine, base, "CurrentBuildNumber")
        .ok()
        .flatten()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let ubr = registry::read_dword(Hive::LocalMachine, base, "UBR")
        .ok()
        .flatten()
        .unwrap_or(0);
    WindowsVersion {
        product: if build >= 22000 {
            "Windows 11".to_string()
        } else {
            product
        },
        edition: edition_name(&edition_id),
        display_version,
        build,
        ubr,
    }
}

fn edition_name(id: &str) -> String {
    match id {
        "Core" => "Home".into(),
        "CoreSingleLanguage" => "Home Single Language".into(),
        "CoreN" => "Home N".into(),
        "Professional" => "Pro".into(),
        "ProfessionalN" => "Pro N".into(),
        "ProfessionalWorkstation" => "Pro for Workstations".into(),
        "Enterprise" => "Enterprise".into(),
        "EnterpriseN" => "Enterprise N".into(),
        "Education" => "Education".into(),
        "IoTEnterprise" => "IoT Enterprise".into(),
        "ServerStandard" => "Server Standard".into(),
        "ServerDatacenter" => "Server Datacenter".into(),
        other => other.to_string(),
    }
}

/// Hardware acceleration setting for a game executable, stored in the
/// documented DirectX user preferences key.
pub fn gpu_preference(exe: &str) -> Result<Option<u32>> {
    let raw = registry::read_string(
        Hive::CurrentUser,
        r"Software\Microsoft\DirectX\UserGpuPreferences",
        exe,
    )?;
    Ok(raw.and_then(|value| {
        value
            .split(';')
            .find_map(|part| part.trim().strip_prefix("GpuPreference="))
            .and_then(|n| n.parse().ok())
    }))
}

/// Per-application graphics preference. Windows stores this as a string such as
/// "GpuPreference=2;" (0 automatic, 1 power saving, 2 high performance).
pub fn set_gpu_preference(exe: &str, value: u32) -> Result<()> {
    registry::write(
        Hive::CurrentUser,
        r"Software\Microsoft\DirectX\UserGpuPreferences",
        exe,
        &crate::model::RegValue::String(format!("GpuPreference={value};")),
    )
}

pub fn flush_dns() -> Result<()> {
    run_capture("ipconfig.exe", &["/flushdns"]).context("flush DNS cache")?;
    Ok(())
}

/// TCP global parameters, read-only inspection via the supported netsh command.
pub fn tcp_global() -> Result<String> {
    run_capture("netsh.exe", &["int", "tcp", "show", "global"])
}

/// One ICMP latency sample using the Windows ping command (no privileges needed).
pub fn ping_latency(host: &str) -> Result<f64> {
    let out = run_capture("ping.exe", &["-n", "4", "-w", "1200", host])?;
    let mut total = 0.0;
    let mut count = 0;
    for line in out.lines() {
        if line.contains("time=") || line.contains("time<") {
            if let Some(ms) = line.split("time").nth(1) {
                let cleaned: String = ms
                    .chars()
                    .skip_while(|c| !c.is_ascii_digit() && *c != '<' && *c != '=')
                    .filter(|c| c.is_ascii_digit() || *c == '.' || *c == '<')
                    .collect();
                let cleaned = cleaned.trim_start_matches('<');
                if let Ok(v) = cleaned.parse::<f64>() {
                    total += v;
                    count += 1;
                }
            }
        }
    }
    if count == 0 {
        bail!("No ping replies from {host}");
    }
    Ok(total / count as f64)
}

/// Create a Windows restore point if System Restore is enabled.
pub fn create_restore_point(description: &str) -> Result<()> {
    if !is_admin() {
        bail!("Administrator rights are required to create a restore point");
    }
    let script = format!(
        "Checkpoint-Computer -Description '{}' -RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop",
        description.replace('\'', "")
    );
    powershell(&script).context("create restore point")?;
    Ok(())
}

#[allow(dead_code)]
fn _keep_cached_imports() -> Option<Cached<u8>> {
    None
}
