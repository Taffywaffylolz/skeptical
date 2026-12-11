//! Gaming behaviour: Game Mode, capture, foreground priority and the
//! documented multimedia scheduler class used by games.

use crate::catalogue::entry::registry;
use crate::model::{Category, Hive, RegValue, Risk, Tweak};

const MULTIMEDIA: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile";

fn r(
    id: &str,
    name: &str,
    risk: Risk,
    hive: Hive,
    path: &str,
    value_name: &str,
    value: RegValue,
    benefit: &str,
) -> Tweak {
    let mut tweak = registry(
        id,
        name,
        Category::Gaming,
        risk,
        hive,
        path,
        value_name,
        value,
        benefit,
    );
    tweak.tags(&["gaming", "performance"])
}

pub fn tweaks() -> Vec<Tweak> {
    let mut v = Vec::new();

    v.push(r(
        "gaming-enable-game-mode",
        "Turn on Windows Game Mode",
        Risk::Low,
        Hive::CurrentUser,
        r"Software\Microsoft\GameBar",
        "AutoGameModeEnabled",
        RegValue::Dword(1),
        "Windows gives the running game priority over background work.",
    ));
    v.push(r("gaming-disable-background-recording", "Turn off background game recording", Risk::Low,
        Hive::CurrentUser, r"Software\Microsoft\Windows\CurrentVersion\GameDVR",
        "AppCaptureEnabled", RegValue::Dword(0),
        "Game DVR stops recording gameplay in the background, which removes CPU, GPU and disk work."));
    v.push(r(
        "gaming-disable-history-capture",
        "Turn off game clip history",
        Risk::Low,
        Hive::CurrentUser,
        r"Software\Microsoft\Windows\CurrentVersion\GameDVR",
        "HistoricalCaptureEnabled",
        RegValue::Dword(0),
        "Windows keeps no rolling clip buffer for the Game Bar.",
    ));
    v.push(r(
        "gaming-disable-game-dvr",
        "Turn off the Game DVR feature",
        Risk::Low,
        Hive::CurrentUser,
        r"System\GameConfigStore",
        "GameDVR_Enabled",
        RegValue::Dword(0),
        "Disables the Game DVR hook that games load at start-up.",
    ));
    v.push(r(
        "gaming-disable-game-dvr-policy",
        "Block Game DVR by policy",
        Risk::Low,
        Hive::LocalMachine,
        r"SOFTWARE\Policies\Microsoft\Windows\GameDVR",
        "AllowGameDVR",
        RegValue::Dword(0),
        "Applies the Game DVR block to every account on this PC.",
    ));
    v.push(r(
        "gaming-disable-game-bar-controller",
        "Turn off the controller Game Bar shortcut",
        Risk::Low,
        Hive::CurrentUser,
        r"Software\Microsoft\GameBar",
        "UseNexusForGameBarEnabled",
        RegValue::Dword(0),
        "The Xbox button on a controller no longer opens the Game Bar over a game.",
    ));
    v.push(r(
        "gaming-disable-game-bar-startup",
        "Turn off the Game Bar welcome panel",
        Risk::Low,
        Hive::CurrentUser,
        r"Software\Microsoft\GameBar",
        "ShowStartupPanel",
        RegValue::Dword(0),
        "The Game Bar no longer opens its start-up panel when a game launches.",
    ));
    v.push(r("gaming-disable-fullscreen-optimisations", "Turn off fullscreen optimisations", Risk::Medium,
        Hive::LocalMachine, r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers",
        "GameDVR_FSEBehavior", RegValue::Dword(2),
        "Games use true exclusive fullscreen where they support it, which can improve frame pacing. Some games may not change resolution cleanly."));
    v.push(r(
        "gaming-honore-fse-preference",
        "Honour per-game fullscreen preference",
        Risk::Medium,
        Hive::LocalMachine,
        r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers",
        "GameDVR_HonorUserFSEBehaviorMode",
        RegValue::Dword(1),
        "Windows respects the fullscreen mode the game asks for instead of overriding it.",
    ));
    v.push(r(
        "gaming-dxgi-fse-compatibility",
        "Use DXGI fullscreen compatibility mode",
        Risk::Medium,
        Hive::LocalMachine,
        r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers",
        "GameDVR_DXGIHonorFSEWindowsCompatible",
        RegValue::Dword(1),
        "DirectX games that request exclusive fullscreen keep that request.",
    ));
    v.push(r(
        "gaming-foreground-priority",
        "Boost foreground application priority",
        Risk::Medium,
        Hive::LocalMachine,
        r"SYSTEM\CurrentControlSet\Control\PriorityControl",
        "Win32PrioritySeparation",
        RegValue::Dword(26),
        "Windows gives the focused game a larger share of CPU scheduling time.",
    ));
    v.push(r(
        "gaming-system-responsiveness",
        "Reserve less CPU for background multimedia",
        Risk::Medium,
        Hive::LocalMachine,
        MULTIMEDIA,
        "SystemResponsiveness",
        RegValue::Dword(10),
        "Lowers the scheduler reservation for background multimedia tasks from 20% to 10%.",
    ));
    v.push(r(
        "gaming-games-task-priority",
        "Raise the games scheduling priority",
        Risk::Low,
        Hive::LocalMachine,
        &format!(r"{MULTIMEDIA}\Tasks\Games"),
        "Priority",
        RegValue::Dword(6),
        "The multimedia scheduler treats game work as high priority.",
    ));
    v.push(r(
        "gaming-games-gpu-priority",
        "Raise the games GPU priority",
        Risk::Low,
        Hive::LocalMachine,
        &format!(r"{MULTIMEDIA}\Tasks\Games"),
        "GPU Priority",
        RegValue::Dword(8),
        "Game GPU work receives the highest multimedia GPU priority.",
    ));
    v.push(r(
        "gaming-games-scheduling-category",
        "Use the High scheduling category for games",
        Risk::Low,
        Hive::LocalMachine,
        &format!(r"{MULTIMEDIA}\Tasks\Games"),
        "Scheduling Category",
        RegValue::String("High".into()),
        "Game threads join the high-priority multimedia scheduling category.",
    ));
    v.push(r(
        "gaming-games-sfio-priority",
        "Set game disk I/O priority to High",
        Risk::Low,
        Hive::LocalMachine,
        &format!(r"{MULTIMEDIA}\Tasks\Games"),
        "SFIO Priority",
        RegValue::String("High".into()),
        "Game asset reads receive high foreground I/O priority while a game runs.",
    ));
    v.push(r("gaming-disable-power-throttling", "Turn off CPU power throttling", Risk::Medium,
        Hive::LocalMachine, r"SYSTEM\CurrentControlSet\Control\Power\PowerThrottling",
        "PowerThrottlingOff", RegValue::Dword(1),
        "Windows stops moving background work to low-power CPU states. This raises power use and heat on laptops."));

    v
}
