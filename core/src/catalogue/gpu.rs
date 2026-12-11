//! GPU-related Windows settings. Driver control panels remain authoritative;
//! Skeptical only changes documented Windows graphics preferences.

use crate::catalogue::entry::registry;
use crate::model::{Category, Hive, RegValue, Risk, Tweak};

pub fn tweaks() -> Vec<Tweak> {
    let mut v = Vec::new();
    v.push(
        registry(
            "gpu-enable-hw-scheduling",
            "Turn on hardware-accelerated GPU scheduling",
            Category::Gpu,
            Risk::Medium,
            Hive::LocalMachine,
            r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers",
            "HwSchMode",
            RegValue::Dword(2),
            "Lets the GPU manage its own command queues instead of the CPU. It needs a supported GPU and driver, and a restart.",
        )
        .min_build(19041)
        .restart(crate::model::Restart::Reboot),
    );
    v.push(
        registry(
            "gpu-enable-vrr",
            "Enable variable refresh rate optimisation",
            Category::Gpu,
            Risk::Low,
            Hive::CurrentUser,
            r"Software\Microsoft\DirectX\GraphicsSettings",
            "VRROptimizeEnable",
            RegValue::Dword(1),
            "Windows offers variable refresh rate to windowed games on a compatible display.",
        )
        .min_build(22000),
    );
    v.push(
        registry(
            "gpu-windowed-game-optimisations",
            "Enable windowed game optimisations",
            Category::Gpu,
            Risk::Low,
            Hive::CurrentUser,
            r"Software\Microsoft\DirectX\GraphicsSettings",
            "SwapEffectUpgradeEnable",
            RegValue::Dword(1),
            "Uses the modern swap effect for windowed and borderless games, which can smooth frame pacing on Windows 11.",
        )
        .min_build(22000),
    );
    v.push(registry(
        "gpu-driver-tdr-delay",
        "Increase the graphics driver reset timeout",
        Category::Gpu,
        Risk::High,
        Hive::LocalMachine,
        r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers",
        "TdrDelay",
        RegValue::Dword(10),
        "Gives the driver ten seconds instead of two before Windows resets a hung GPU. It can turn a short visual freeze into a longer one and hides driver faults, so it is high risk. It requires a restart.",
    ));
    v
}
