//! Real hardware detection. WMI/CIM is queried once; live values come from
//! `sysinfo` and the Windows performance APIs.

use std::path::PathBuf;

use anyhow::Result;
use serde::{Deserialize, Serialize};
use sysinfo::{Disks, Networks, System};

use crate::platform::inventory::{self, DriveInfo};
use crate::platform::registry::{self, Hive};
use crate::platform::win;
use crate::util::powershell;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct GpuInfo {
    pub name: String,
    pub driver_version: String,
    pub memory_bytes: Option<u64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct MemoryModule {
    pub slot: String,
    pub size: u64,
    pub speed_mhz: Option<u32>,
    pub manufacturer: String,
    pub part_number: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HardwareInfo {
    pub hostname: String,
    pub cpu: String,
    pub cpu_cores: usize,
    pub cpu_threads: usize,
    pub cpu_max_mhz: Option<u32>,
    pub gpus: Vec<GpuInfo>,
    pub ram_total: u64,
    pub ram_modules: Vec<MemoryModule>,
    pub motherboard: String,
    pub bios: String,
    pub windows_product: String,
    pub windows_edition: String,
    pub windows_version: String,
    pub windows_build: u32,
    pub windows_ubr: u32,
    pub architecture: String,
    pub power_plan: String,
    pub drives: Vec<DriveInfo>,
    pub uptime_seconds: u64,
    pub is_admin: bool,
    pub reboot_required: bool,
    pub secure_boot: String,
    pub virt_enabled: Option<bool>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LiveStats {
    pub cpu_usage: f32,
    pub ram_used: u64,
    pub ram_total: u64,
    pub ram_percent: f32,
    pub swap_used: u64,
    pub disk_used_percent: f32,
    pub disk_io_read: u64,
    pub disk_io_write: u64,
    pub net_down: u64,
    pub net_up: u64,
    pub process_count: usize,
    pub thread_count: usize,
    pub gpu_usage: Option<f32>,
    pub cpu_temp: Option<f32>,
    pub uptime_seconds: u64,
    pub disk_read_rate: f64,
    pub disk_write_rate: f64,
    pub net_down_rate: f64,
    pub net_up_rate: f64,
}

#[derive(Deserialize)]
struct RawHardware {
    #[serde(rename = "Cpu", default)]
    cpu: String,
    #[serde(rename = "Cores", default)]
    cores: u32,
    #[serde(rename = "Threads", default)]
    threads: u32,
    #[serde(rename = "MaxClock", default)]
    max_clock: u32,
    #[serde(rename = "BoardMaker", default)]
    board_maker: String,
    #[serde(rename = "BoardProduct", default)]
    board_product: String,
    #[serde(rename = "Bios", default)]
    bios: String,
    #[serde(rename = "Modules", default)]
    modules: Vec<RawModule>,
    #[serde(rename = "GpuName", default)]
    gpu_name: String,
    #[serde(rename = "GpuDriver", default)]
    gpu_driver: String,
    #[serde(rename = "SecureBoot")]
    secure_boot: Option<bool>,
    #[serde(rename = "Virt")]
    virt: Option<bool>,
    #[serde(rename = "Ram", default)]
    ram: u64,
}

#[derive(Deserialize, Default)]
struct RawModule {
    #[serde(rename = "Slot", default)]
    slot: String,
    #[serde(rename = "Capacity", default)]
    capacity: u64,
    #[serde(rename = "Speed", default)]
    speed: u32,
    #[serde(rename = "Maker", default)]
    maker: String,
    #[serde(rename = "Part", default)]
    part: String,
}

fn cim_hardware() -> Option<RawHardware> {
    let script = r#"
[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false)
$cpu = Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1
$board = Get-CimInstance Win32_BaseBoard -ErrorAction SilentlyContinue | Select-Object -First 1
$bios = Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue | Select-Object -First 1
$gpu = Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch 'Remote|Basic Display' } | Select-Object -First 1
$mods = @(Get-CimInstance Win32_PhysicalMemory -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Slot=$_.DeviceLocator; Capacity=[uint64]$_.Capacity; Speed=[uint32]$_.Speed; Maker=$_.Manufacturer; Part=$_.PartNumber } })
$sb = $null
try { $sb = Confirm-SecureBootUEFI -ErrorAction Stop } catch {}
$virt = $null
try { $virt = (Get-CimInstance Win32_Processor -ErrorAction Stop | Select-Object -First 1).VirtualizationFirmwareEnabled } catch {}
[pscustomobject]@{
  Cpu = if ($cpu) { $cpu.Name.Trim() } else { '' }
  Cores = if ($cpu) { [uint32]$cpu.NumberOfCores } else { 0 }
  Threads = if ($cpu) { [uint32]$cpu.NumberOfLogicalProcessors } else { 0 }
  MaxClock = if ($cpu) { [uint32]$cpu.MaxClockSpeed } else { 0 }
  BoardMaker = if ($board) { $board.Manufacturer } else { '' }
  BoardProduct = if ($board) { $board.Product } else { '' }
  Bios = if ($bios) { "$($bios.Manufacturer) $($bios.SMBIOSBIOSVersion)".Trim() } else { '' }
  Modules = $mods
  GpuName = if ($gpu) { $gpu.Name } else { '' }
  GpuDriver = if ($gpu) { $gpu.DriverVersion } else { '' }
  SecureBoot = $sb
  Virt = $virt
  Ram = [uint64](Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue).TotalPhysicalMemory
} | ConvertTo-Json -Compress -Depth 4
"#;
    let raw = powershell(script).ok()?;
    let raw = raw.trim_start_matches('\u{feff}').trim();
    serde_json::from_str(raw).ok()
}

fn gpu_memory(name: &str) -> Option<u64> {
    let base = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}";
    for sub in registry::subkeys(Hive::LocalMachine, base).ok()? {
        let path = format!(r"{base}\{sub}");
        let desc = registry::read_string(Hive::LocalMachine, &path, "DriverDesc")
            .ok()
            .flatten();
        if desc.as_deref() == Some(name) {
            if let Some(crate::model::RegValue::Qword(bytes)) = registry::read(
                Hive::LocalMachine,
                &path,
                "HardwareInformation.qwMemorySize",
            )
            .ok()
            .flatten()
            {
                return Some(bytes);
            }
            if let Ok(Some(crate::model::RegValue::Dword(v))) =
                registry::read(Hive::LocalMachine, &path, "HardwareInformation.MemorySize")
            {
                return Some(v as u64);
            }
        }
    }
    None
}

fn secure_boot_label(raw: Option<bool>) -> String {
    match raw {
        Some(true) => "Enabled".into(),
        Some(false) => "Disabled".into(),
        None => "Not reported".into(),
    }
}

pub fn collect() -> HardwareInfo {
    let mut sys = System::new_all().ok();
    if let Some(system) = sys.as_mut() {
        system.refresh_cpu_all();
        system.refresh_memory();
    }
    let cim = cim_hardware();
    let version = win::windows_version();
    let threads_detected = sys.as_ref().map(|system| system.cpus().len()).unwrap_or(0);

    let cpu = match &cim {
        Some(c) if !c.cpu.trim().is_empty() => c.cpu.clone(),
        _ => sys
            .as_ref()
            .and_then(|system| system.cpus().first())
            .map(|c| c.brand().trim().to_string())
            .unwrap_or_else(|| "Unknown processor".into()),
    };
    let cpu_cores = cim
        .as_ref()
        .map(|c| c.cores as usize)
        .filter(|c| *c > 0)
        .unwrap_or_else(|| {
            System::physical_core_count()
                .ok()
                .filter(|c| *c > 0)
                .unwrap_or(threads_detected.max(1))
        });
    let cpu_threads = cim
        .as_ref()
        .map(|c| c.threads as usize)
        .filter(|c| *c > 0)
        .unwrap_or(threads_detected.max(cpu_cores));
    let cpu_max = cim.as_ref().map(|c| c.max_clock).filter(|m| *m > 0);

    let mut gpus = Vec::new();
    if let Some(c) = &cim {
        if !c.gpu_name.trim().is_empty() {
            gpus.push(GpuInfo {
                name: c.gpu_name.trim().to_string(),
                driver_version: c.gpu_driver.clone(),
                memory_bytes: gpu_memory(c.gpu_name.trim()),
            });
        }
    }
    if gpus.is_empty() {
        // Registry fallback for display adapters.
        let base = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}";
        for sub in registry::subkeys(Hive::LocalMachine, base).unwrap_or_default() {
            let path = format!(r"{base}\{sub}");
            if let Ok(Some(name)) = registry::read_string(Hive::LocalMachine, &path, "DriverDesc") {
                if name.contains("Remote") {
                    continue;
                }
                gpus.push(GpuInfo {
                    driver_version: registry::read_string(
                        Hive::LocalMachine,
                        &path,
                        "DriverVersion",
                    )
                    .ok()
                    .flatten()
                    .unwrap_or_default(),
                    memory_bytes: gpu_memory(&name),
                    name,
                });
            }
        }
    }
    gpus.dedup_by(|a, b| a.name.eq_ignore_ascii_case(&b.name));
    if gpus.is_empty() {
        gpus.push(GpuInfo {
            name: "Graphics adapter not reported".into(),
            ..Default::default()
        });
    }

    let modules = cim
        .as_ref()
        .map(|c| {
            c.modules
                .iter()
                .map(|m| MemoryModule {
                    slot: if m.slot.is_empty() {
                        "Slot".into()
                    } else {
                        m.slot.clone()
                    },
                    size: m.capacity,
                    speed_mhz: (m.speed > 0).then_some(m.speed),
                    manufacturer: m.maker.trim().to_string(),
                    part_number: m.part.trim().to_string(),
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let board = cim
        .as_ref()
        .map(|c| format!("{} {}", c.board_maker.trim(), c.board_product.trim()))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Motherboard not reported".into());

    let power_plan = win::power_plans()
        .ok()
        .and_then(|plans| plans.into_iter().find(|p| p.active))
        .map(|p| p.name)
        .unwrap_or_else(|| "Unknown".into());

    let disks = inventory::drives();
    let sys_ram = sys
        .as_ref()
        .map(|system| system.total_memory())
        .unwrap_or(0);
    let module_ram: u64 = modules.iter().map(|m| m.size).sum();

    HardwareInfo {
        hostname: System::host_name().unwrap_or_else(|_| "This PC".into()),
        cpu,
        cpu_cores,
        cpu_threads,
        cpu_max_mhz: cpu_max,
        gpus,
        ram_total: if sys_ram > 0 {
            sys_ram
        } else if module_ram > 0 {
            module_ram
        } else {
            cim.as_ref().map(|c| c.ram).unwrap_or(0)
        },
        ram_modules: modules,
        motherboard: board,
        bios: cim
            .as_ref()
            .map(|c| c.bios.trim().to_string())
            .unwrap_or_default(),
        windows_product: version.product,
        windows_edition: version.edition,
        windows_version: if version.display_version.is_empty() {
            "Unknown".into()
        } else {
            version.display_version
        },
        windows_build: version.build,
        windows_ubr: version.ubr,
        architecture: std::env::consts::ARCH.to_string(),
        power_plan,
        drives: disks,
        uptime_seconds: System::uptime().unwrap_or(0),
        is_admin: win::is_admin(),
        reboot_required: win::reboot_required(),
        secure_boot: secure_boot_label(cim.as_ref().and_then(|c| c.secure_boot)),
        virt_enabled: cim.as_ref().and_then(|c| c.virt),
    }
}

/// One synchronous live sample, used by the async monitor.
pub fn live(
    sys: &mut System,
    networks: &mut Networks,
    disks: &mut Disks,
    gpu: Option<f32>,
) -> LiveStats {
    sys.refresh_cpu_usage();
    sys.refresh_memory();
    networks.refresh(true);
    disks.refresh(true);

    let cpu_usage = if sys.cpus().is_empty() {
        0.0
    } else {
        sys.cpus().iter().map(|c| c.usage()).sum::<f32>() / sys.cpus().len() as f32
    };
    let ram_used = sys.used_memory();
    let ram_total = sys.total_memory();
    let mut read = 0u64;
    let mut write = 0u64;
    let mut disk_pct = 0f32;
    for disk in disks.iter() {
        let usage = disk.usage();
        read += usage.read_bytes;
        write += usage.written_bytes;
        let total = disk.total_space().max(1);
        disk_pct = disk_pct.max(((total - disk.available_space()) as f32 / total as f32) * 100.0);
    }
    let mut down = 0u64;
    let mut up = 0u64;
    for (_, data) in networks.iter() {
        down += data.received();
        up += data.transmitted();
    }
    LiveStats {
        cpu_usage,
        ram_used,
        ram_total,
        ram_percent: if ram_total > 0 {
            ram_used as f32 / ram_total as f32 * 100.0
        } else {
            0.0
        },
        swap_used: sys.used_swap(),
        disk_used_percent: disk_pct,
        disk_io_read: read,
        disk_io_write: write,
        net_down: down,
        net_up: up,
        process_count: sys.processes().len(),
        thread_count: sys
            .processes()
            .values()
            .map(|p| p.tasks().map(|t| t.len()).unwrap_or(0))
            .sum(),
        gpu_usage: gpu,
        cpu_temp: inventory::temperature_summary()
            .and_then(|s| s.trim_end_matches(" °C").parse::<f32>().ok()),
        uptime_seconds: System::uptime().unwrap_or(0),
        disk_read_rate: 0.0,
        disk_write_rate: 0.0,
        net_down_rate: 0.0,
        net_up_rate: 0.0,
    }
}

pub fn power_plan_name() -> String {
    win::power_plans()
        .ok()
        .and_then(|p| p.into_iter().find(|x| x.active))
        .map(|x| x.name)
        .unwrap_or_else(|| "Unknown".into())
}

pub fn exe_icon_path() -> Option<PathBuf> {
    None
}
