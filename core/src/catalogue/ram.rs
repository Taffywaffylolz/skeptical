//! Memory management settings. Skeptical does not ship fake RAM cleaners.

use crate::catalogue::entry::registry;
use crate::model::{Category, Hive, RegValue, Risk, Tweak};

const MM: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management";

pub fn tweaks() -> Vec<Tweak> {
    let mut v = Vec::new();
    v.push(registry(
        "ram-keep-pagefile-cleanup-off",
        "Skip page-file wiping at shutdown",
        Category::Ram,
        Risk::Medium,
        Hive::LocalMachine,
        MM,
        "ClearPageFileAtShutdown",
        RegValue::Dword(0),
        "Windows stops overwriting the page file on every shutdown, which shortens shutdown time. The page file may keep data from the previous session, so laptops that travel should not use this.",
    ));
    v.push(registry(
        "ram-large-system-cache",
        "Prefer a large system file cache",
        Category::Ram,
        Risk::Medium,
        Hive::LocalMachine,
        MM,
        "LargeSystemCache",
        RegValue::Dword(1),
        "Windows keeps a larger file cache in RAM. This can help file servers and large projects but leaves less memory for applications, so it is not recommended on 8 GB systems.",
    ));
    v.push(registry(
        "ram-keep-kernel-in-memory",
        "Keep the kernel in physical memory",
        Category::Ram,
        Risk::High,
        Hive::LocalMachine,
        MM,
        "DisablePagingExecutive",
        RegValue::Dword(1),
        "Stops Windows paging kernel code and drivers to disk, which can reduce latency. On low-memory systems it can cause paging pressure and instability, so it is high risk.",
    ));
    v
}
