//! File-system and storage preferences.

use crate::catalogue::entry::registry;
use crate::model::{Category, Hive, RegValue, Risk, Tweak};

pub fn tweaks() -> Vec<Tweak> {
    let mut v = Vec::new();
    v.push(registry(
        "storage-disable-last-access",
        "Stop updating file last-access timestamps",
        Category::Storage,
        Risk::Low,
        Hive::LocalMachine,
        r"SYSTEM\CurrentControlSet\Control\FileSystem",
        "NtfsDisableLastAccessUpdate",
        RegValue::Dword(1),
        "NTFS stops writing a timestamp every time a file is read, which reduces small disk writes. It also makes forensic last-access data less useful. No file content is touched.",
    ));
    v.push(registry(
        "storage-disable-8dot3-names",
        "Stop creating 8.3 short file names",
        Category::Storage,
        Risk::Medium,
        Hive::LocalMachine,
        r"SYSTEM\CurrentControlSet\Control\FileSystem",
        "NtfsDisable8dot3NameCreation",
        RegValue::Dword(1),
        "New files no longer get a legacy 8.3 alias, which reduces metadata writes. Very old 16-bit applications that depend on short names can fail.",
    ));
    v.push(registry(
        "storage-disable-thumbnail-cache",
        "Stop storing Explorer thumbnail cache",
        Category::Storage,
        Risk::Low,
        Hive::CurrentUser,
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        "DisableThumbnailCache",
        RegValue::Dword(1),
        "Explorer stops keeping a thumbnail database, which frees disk space. Folders with large images take longer to display their previews.",
    ));
    v.push(registry(
        "storage-enable-retrim",
        "Keep automatic TRIM for solid-state drives",
        Category::Storage,
        Risk::Low,
        Hive::LocalMachine,
        r"SYSTEM\CurrentControlSet\Control\FileSystem",
        "DisableDeleteNotify",
        RegValue::Dword(0),
        "Ensures Windows tells an SSD which blocks are free. TRIM keeps write speed and drive endurance healthy. It has no effect on hard disks.",
    ));
    v
}
