//! Windows shell, Explorer, notifications, search and servicing preferences.

use crate::catalogue::entry::registry;
use crate::model::{Category, Hive, RegValue, Restart, Risk, Tweak};

const ADV: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced";
const SEARCH: &str = r"Software\Microsoft\Windows\CurrentVersion\Search";
const CDM: &str = r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager";
const POLICIES: &str = r"SOFTWARE\Policies\Microsoft\Windows";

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
        Category::Windows,
        risk,
        hive,
        path,
        value_name,
        value,
        benefit,
    );
    let shell = path.starts_with("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer")
        || path.starts_with("Control Panel\\Desktop")
        || path.starts_with("Software\\Microsoft\\Windows\\CurrentVersion\\Themes");
    tweak.restart = if shell {
        Restart::Explorer
    } else {
        Restart::None
    };
    tweak.tags(&["windows", "shell"])
}

pub fn tweaks() -> Vec<Tweak> {
    let mut v = Vec::new();

    // Explorer behaviour -----------------------------------------------------
    v.push(r("win-show-file-extensions", "Show file extensions in Explorer", Risk::Low,
        Hive::CurrentUser, ADV, "HideFileExt", RegValue::Dword(0),
        "Files keep their real extension, so you can tell a document from an executable at a glance."));
    v.push(r("win-show-hidden-files", "Show hidden files and folders", Risk::Low,
        Hive::CurrentUser, ADV, "Hidden", RegValue::Dword(1),
        "Hidden configuration folders become visible in Explorer, which helps audits and troubleshooting."));
    v.push(r("win-show-protected-system-files", "Show protected operating system files", Risk::Medium,
        Hive::CurrentUser, ADV, "ShowSuperHidden", RegValue::Dword(1),
        "Shows protected system files. Read-only display change; deleting these files can break Windows."));
    v.push(r(
        "win-open-this-pc",
        "Open This PC instead of Quick Access",
        Risk::Low,
        Hive::CurrentUser,
        ADV,
        "LaunchTo",
        RegValue::Dword(1),
        "Explorer opens straight to drives and folders instead of the recent-files view.",
    ));
    v.push(r(
        "win-compact-explorer",
        "Use compact Explorer spacing",
        Risk::Low,
        Hive::CurrentUser,
        ADV,
        "UseCompactMode",
        RegValue::Dword(1),
        "Fits more files on screen by reducing row padding.",
    ));
    v.push(r(
        "win-disable-aero-shake",
        "Turn off Aero Shake",
        Risk::Low,
        Hive::CurrentUser,
        ADV,
        "DisallowShaking",
        RegValue::Dword(1),
        "Moving a window no longer minimises every other window by accident.",
    ));
    v.push(r(
        "win-enable-end-task",
        "Enable End Task on the taskbar",
        Risk::Low,
        Hive::CurrentUser,
        ADV,
        "TaskbarEndTask",
        RegValue::Dword(1),
        "Adds End Task to the right-click menu of taskbar buttons on Windows 11.",
    ));
    v.push(r(
        "win-disable-task-view-button",
        "Hide the Task View button",
        Risk::Low,
        Hive::CurrentUser,
        ADV,
        "ShowTaskViewButton",
        RegValue::Dword(0),
        "Removes an unused button from the taskbar and frees title-bar space.",
    ));
    v.push(r("win-disable-widgets", "Turn off the Widgets panel", Risk::Low,
        Hive::CurrentUser, ADV, "TaskbarDa", RegValue::Dword(0),
        "Removes the Widgets feed, its background network use and the taskbar button on Windows 11."));
    v.push(r(
        "win-disable-chat-icon",
        "Hide the Chat icon",
        Risk::Low,
        Hive::CurrentUser,
        ADV,
        "TaskbarMn",
        RegValue::Dword(0),
        "Removes the consumer Chat shortcut from the Windows 11 taskbar.",
    ));
    v.push(r(
        "win-disable-start-recommendations",
        "Turn off Start menu recommendations",
        Risk::Low,
        Hive::CurrentUser,
        ADV,
        "Start_IrisRecommendations",
        RegValue::Dword(0),
        "The recommended section stops promoting apps and files you did not pin.",
    ));
    v.push(r(
        "win-disable-start-account-alerts",
        "Turn off Start account notifications",
        Risk::Low,
        Hive::CurrentUser,
        ADV,
        "Start_AccountNotifications",
        RegValue::Dword(0),
        "Stops account-related badges and prompts inside the Start menu.",
    ));
    v.push(r(
        "win-disable-sync-provider-ads",
        "Turn off Explorer sync provider ads",
        Risk::Low,
        Hive::CurrentUser,
        ADV,
        "ShowSyncProviderNotifications",
        RegValue::Dword(0),
        "Stops OneDrive and other providers from showing promotional banners in Explorer.",
    ));
    v.push(r(
        "win-disable-recent-files",
        "Stop tracking recent files",
        Risk::Low,
        Hive::CurrentUser,
        ADV,
        "Start_TrackDocs",
        RegValue::Dword(0),
        "Explorer no longer records documents you open in the Recent list.",
    ));
    v.push(r(
        "win-disable-recent-programs",
        "Stop tracking recent programs",
        Risk::Low,
        Hive::CurrentUser,
        ADV,
        "Start_TrackProgs",
        RegValue::Dword(0),
        "Windows stops building a list of programs you launch for recent-item suggestions.",
    ));
    v.push(r(
        "win-quick-access-compact",
        "Hide recent files in Quick Access",
        Risk::Low,
        Hive::CurrentUser,
        ADV,
        "ShowRecent",
        RegValue::Dword(0),
        "Quick Access shows pinned folders only, without a recent-file history.",
    ));
    v.push(r(
        "win-disable-startup-delay",
        "Remove the Explorer startup delay",
        Risk::Low,
        Hive::CurrentUser,
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\Serialize",
        "StartupDelayInMSec",
        RegValue::Dword(0),
        "Explorer starts without its artificial delay after sign-in.",
    ));
    v.push(r("win-menu-show-delay", "Remove the menu open delay", Risk::Low,
        Hive::CurrentUser, r"Control Panel\Desktop", "MenuShowDelay", RegValue::String("0".into()),
        "Menus open immediately instead of waiting 400 milliseconds. The setting is a string value in Windows."));
    v.push(r(
        "win-disable-taskbar-animations",
        "Turn off taskbar animations",
        Risk::Low,
        Hive::CurrentUser,
        ADV,
        "TaskbarAnimations",
        RegValue::Dword(0),
        "Taskbar buttons update without the fade and slide animation.",
    ));
    v.push(r(
        "win-disable-transparency",
        "Turn off window transparency",
        Risk::Low,
        Hive::CurrentUser,
        r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
        "EnableTransparency",
        RegValue::Dword(0),
        "Windows stops blending the desktop behind window chrome, which reduces graphics work.",
    ));
    v.push(r(
        "win-taskbar-left",
        "Align the taskbar to the left",
        Risk::Low,
        Hive::CurrentUser,
        ADV,
        "TaskbarAl",
        RegValue::Dword(0),
        "Uses the classic left-aligned taskbar layout on Windows 11.",
    ));

    // Suggestions, tips and content ----------------------------------------
    v.push(r(
        "win-disable-tips",
        "Turn off Windows tips and suggestions",
        Risk::Low,
        Hive::CurrentUser,
        CDM,
        "SoftLandingEnabled",
        RegValue::Dword(0),
        "Stops the Windows welcome tips that appear after updates and feature rollouts.",
    ));
    v.push(r(
        "win-disable-suggested-content",
        "Turn off suggested content in Settings",
        Risk::Low,
        Hive::CurrentUser,
        CDM,
        "SubscribedContent-338393Enabled",
        RegValue::Dword(0),
        "The Settings app stops showing promoted content and app suggestions.",
    ));
    v.push(r(
        "win-disable-settings-suggestions",
        "Turn off Settings app suggestions",
        Risk::Low,
        Hive::CurrentUser,
        CDM,
        "SystemPaneSuggestionsEnabled",
        RegValue::Dword(0),
        "Removes suggestion cards from the Settings home page.",
    ));
    v.push(r(
        "win-disable-welcome-experience",
        "Turn off the Windows welcome experience",
        Risk::Low,
        Hive::CurrentUser,
        CDM,
        "SubscribedContent-310093Enabled",
        RegValue::Dword(0),
        "Windows no longer opens a full-screen tour after major updates.",
    ));
    v.push(r(
        "win-disable-get-more",
        "Turn off Get more out of Windows prompts",
        Risk::Low,
        Hive::CurrentUser,
        CDM,
        "SubscribedContent-338388Enabled",
        RegValue::Dword(0),
        "Stops Microsoft 365 and OneDrive upsell prompts after sign-in.",
    ));
    v.push(r(
        "win-disable-lockscreen-spotlight",
        "Turn off Windows Spotlight on the lock screen",
        Risk::Low,
        Hive::CurrentUser,
        CDM,
        "RotatingLockScreenEnabled",
        RegValue::Dword(0),
        "The lock screen keeps a stable picture instead of downloading rotating images and tips.",
    ));
    v.push(r(
        "win-disable-lockscreen-tips",
        "Turn off lock screen tips",
        Risk::Low,
        Hive::CurrentUser,
        CDM,
        "RotatingLockScreenOverlayEnabled",
        RegValue::Dword(0),
        "Removes Spotlight overlay text such as fun facts and ads from the lock screen.",
    ));
    v.push(r(
        "win-disable-silent-app-install",
        "Turn off silent app suggestions",
        Risk::Low,
        Hive::CurrentUser,
        CDM,
        "SilentInstalledAppsEnabled",
        RegValue::Dword(0),
        "Windows stops silently installing promoted Store apps for your account.",
    ));
    v.push(r(
        "win-disable-preinstalled-suggestions",
        "Turn off pre-installed app suggestions",
        Risk::Low,
        Hive::CurrentUser,
        CDM,
        "PreInstalledAppsEnabled",
        RegValue::Dword(0),
        "Stops Windows from re-offering apps that arrive as pre-installation stubs.",
    ));
    v.push(r(
        "win-disable-soft-landing",
        "Turn off app install recommendations",
        Risk::Low,
        Hive::CurrentUser,
        CDM,
        "SubscribedContent-338389Enabled",
        RegValue::Dword(0),
        "Stops app-install suggestions shown in the Start menu and notification area.",
    ));

    // Notifications ---------------------------------------------------------
    v.push(r(
        "win-disable-notifications",
        "Turn off Windows notifications",
        Risk::Medium,
        Hive::CurrentUser,
        r"Software\Microsoft\Windows\CurrentVersion\PushNotifications",
        "ToastEnabled",
        RegValue::Dword(0),
        "Stops toast banners and sounds. Calendar and security alerts will not appear either.",
    ));
    v.push(r(
        "win-disable-notification-sounds",
        "Turn off notification sounds",
        Risk::Low,
        Hive::CurrentUser,
        r"Software\Microsoft\Windows\CurrentVersion\Notifications\Settings",
        "NOC_GLOBAL_SETTING_ALLOW_NOTIFICATION_SOUND",
        RegValue::Dword(0),
        "Notifications stay silent while banners remain available.",
    ));

    // Search ---------------------------------------------------------------
    v.push(r(
        "win-disable-bing-web-search",
        "Remove web results from Start search",
        Risk::Low,
        Hive::CurrentUser,
        SEARCH,
        "BingSearchEnabled",
        RegValue::Dword(0),
        "Start search uses local files and apps only, without Bing requests.",
    ));
    v.push(r(
        "win-disable-search-highlights",
        "Turn off search highlights",
        Risk::Low,
        Hive::CurrentUser,
        r"Software\Microsoft\Windows\CurrentVersion\Search\Settings",
        "IsDynamicSearchBoxEnabled",
        RegValue::Dword(0),
        "The search box stops showing rotating daily highlights and illustrations.",
    ));
    v.push(r(
        "win-hide-search-box",
        "Hide the taskbar search box",
        Risk::Low,
        Hive::CurrentUser,
        SEARCH,
        "SearchboxTaskbarMode",
        RegValue::Dword(0),
        "Replaces the large search box with more taskbar space. Win key search still works.",
    ));
    v.push(r(
        "win-disable-cortana",
        "Turn off Cortana",
        Risk::Medium,
        Hive::LocalMachine,
        &format!(r"{POLICIES}\Windows Search"),
        "AllowCortana",
        RegValue::Dword(0),
        "Disables the Cortana assistant for all users through policy. Local search is unaffected.",
    ));
    v.push(r(
        "win-disable-cloud-search",
        "Turn off cloud content search",
        Risk::Low,
        Hive::LocalMachine,
        &format!(r"{POLICIES}\Windows Search"),
        "AllowCloudSearch",
        RegValue::Dword(0),
        "Search stops querying OneDrive and SharePoint content in the cloud.",
    ));
    v.push(r(
        "win-disable-web-search-policy",
        "Block web results in search (policy)",
        Risk::Low,
        Hive::LocalMachine,
        &format!(r"{POLICIES}\Windows Search"),
        "DisableWebSearch",
        RegValue::Dword(1),
        "Applies the no-web-results behaviour for every account on this PC.",
    ));
    v.push(r(
        "win-disable-search-location",
        "Stop search from using your location",
        Risk::Low,
        Hive::LocalMachine,
        &format!(r"{POLICIES}\Windows Search"),
        "AllowSearchToUseLocation",
        RegValue::Dword(0),
        "Search no longer sends location context when it tries to improve local results.",
    ));

    // Background activity ---------------------------------------------------
    v.push(r(
        "win-disable-background-apps",
        "Turn off background apps",
        Risk::Medium,
        Hive::CurrentUser,
        r"Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications",
        "GlobalUserDisabled",
        RegValue::Dword(1),
        "Store apps stop running and updating while they are not in the foreground.",
    ));
    v.push(r("win-deny-background-policy", "Deny background activation for all apps", Risk::Medium,
        Hive::LocalMachine, &format!(r"{POLICIES}\AppPrivacy"), "LetAppsRunInBackground",
        RegValue::Dword(2),
        "Applies the strongest background-app restriction to every user. Messaging notifications may stop."));
    v.push(r(
        "win-enable-storage-sense",
        "Turn on Storage Sense",
        Risk::Low,
        Hive::CurrentUser,
        r"Software\Microsoft\Windows\CurrentVersion\StorageSense\Parameters\StoragePolicy",
        "01",
        RegValue::Dword(1),
        "Windows starts automatic cleanup of temporary files when disk space is low.",
    ));
    v.push(r("win-disable-delivery-optimisation-upload", "Stop Delivery Optimisation uploads", Risk::Low,
        Hive::LocalMachine, r"SOFTWARE\Microsoft\Windows\CurrentVersion\DeliveryOptimization\Config",
        "DODownloadMode", RegValue::Dword(0),
        "Windows Update downloads from Microsoft only and does not share update content with other PCs."));

    // Privacy-adjacent Windows content -------------------------------------
    v.push(r(
        "win-disable-clipboard-history",
        "Turn off clipboard history",
        Risk::Low,
        Hive::CurrentUser,
        r"Software\Microsoft\Clipboard",
        "EnableClipboardHistory",
        RegValue::Dword(0),
        "Windows stops keeping copied text and images in a local history buffer.",
    ));
    v.push(r(
        "win-disable-cross-device-clipboard",
        "Turn off clipboard sync across devices",
        Risk::Medium,
        Hive::LocalMachine,
        &format!(r"{POLICIES}\System"),
        "AllowCrossDeviceClipboard",
        RegValue::Dword(0),
        "Clipboard content is never uploaded for use on another signed-in device.",
    ));
    v.push(r(
        "win-disable-first-logon-animation",
        "Turn off the first sign-in animation",
        Risk::Low,
        Hive::LocalMachine,
        &format!(r"{POLICIES}\System"),
        "EnableFirstLogonAnimation",
        RegValue::Dword(0),
        "Sign-in skips the initial 'Hi' animation on new accounts.",
    ));
    v.push(r("win-disable-copilot", "Turn off Windows Copilot", Risk::Medium,
        Hive::LocalMachine, &format!(r"{POLICIES}\WindowsCopilot"), "TurnOffWindowsCopilot",
        RegValue::Dword(1),
        "Removes Copilot from the taskbar and blocks its integration on Windows 11. Marked medium because it removes an app feature."));
    v.push(r(
        "win-disable-recall",
        "Turn off Windows Recall",
        Risk::Medium,
        Hive::LocalMachine,
        &format!(r"{POLICIES}\WindowsAI"),
        "DisableAIDataAnalysis",
        RegValue::Dword(1),
        "Windows stops taking snapshots of screen content for Recall on Copilot+ PCs.",
    ));
    v.push(r("win-disable-remote-assistance", "Turn off Remote Assistance", Risk::Medium,
        Hive::LocalMachine, r"SYSTEM\CurrentControlSet\Control\Remote Assistance", "fAllowToGetHelp",
        RegValue::Dword(0),
        "Other people can no longer offer remote help sessions on this PC. Remote Desktop is not changed."));
    v.push(r(
        "win-disable-lock-screen",
        "Skip the lock screen",
        Risk::Low,
        Hive::LocalMachine,
        &format!(r"{POLICIES}\Personalization"),
        "NoLockScreen",
        RegValue::Dword(1),
        "Sign-in goes straight to the password or PIN prompt instead of an extra lock-screen step.",
    ));
    v.push(r(
        "win-disable-signin-name",
        "Hide the last signed-in account name",
        Risk::Low,
        Hive::LocalMachine,
        &format!(r"{POLICIES}\System"),
        "DontDisplayLastUserName",
        RegValue::Dword(1),
        "The sign-in screen no longer shows the last account name, a small privacy hardening step.",
    ));
    v.push(r("win-fast-startup", "Turn on Fast Startup", Risk::Low,
        Hive::LocalMachine, r"SYSTEM\CurrentControlSet\Control\Session Manager\Power",
        "HiberbootEnabled", RegValue::Dword(1),
        "Windows keeps the kernel session in the hibernation file for faster boot. A full restart still refreshes everything."));
    v.push(r(
        "win-disable-windows-ink",
        "Hide the Windows Ink Workspace",
        Risk::Low,
        Hive::CurrentUser,
        r"Software\Microsoft\Windows\CurrentVersion\PenWorkspace",
        "PenWorkspaceButtonDesiredVisibility",
        RegValue::Dword(0),
        "Removes the pen workspace shortcut from the taskbar.",
    ));
    v.push(r(
        "win-disable-recently-added-apps",
        "Stop recently added app highlights",
        Risk::Low,
        Hive::CurrentUser,
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        "Start_NotifyNewApps",
        RegValue::Dword(0),
        "Start stops highlighting newly installed apps with a 'new' badge.",
    ));
    v.push(r(
        "win-fullscreen-start-menu",
        "Use full-screen Start menu",
        Risk::Low,
        Hive::CurrentUser,
        ADV,
        "Start_ShowFullScreen",
        RegValue::Dword(1),
        "The Start menu opens full screen, which can be easier on tablets and small laptops.",
    ));
    v.push(r(
        "win-show-seconds-taskbar",
        "Show seconds in the taskbar clock",
        Risk::Low,
        Hive::CurrentUser,
        ADV,
        "ShowSecondsInSystemClock",
        RegValue::Dword(1),
        "The clock shows seconds, which helps when timing logs, builds and network tests.",
    ));
    v.push(r(
        "win-disable-frequent-folders",
        "Hide frequent folders in Quick Access",
        Risk::Low,
        Hive::CurrentUser,
        ADV,
        "ShowFrequent",
        RegValue::Dword(0),
        "Quick Access stops listing folders you open often, leaving your pinned shortcuts.",
    ));
    v.push(r(
        "win-small-taskbar-buttons",
        "Use small taskbar buttons",
        Risk::Low,
        Hive::CurrentUser,
        ADV,
        "TaskbarSmallIcons",
        RegValue::Dword(1),
        "Taskbar buttons become compact, freeing horizontal space on smaller displays.",
    ));
    v.push(r(
        "win-hide-people-bar",
        "Hide the People bar",
        Risk::Low,
        Hive::CurrentUser,
        ADV,
        "PeopleBand",
        RegValue::Dword(0),
        "Removes the People contact strip from the taskbar on supported Windows 10 builds.",
    ));
    v.push(r(
        "win-hide-meet-now",
        "Hide the Meet Now icon",
        Risk::Low,
        Hive::CurrentUser,
        ADV,
        "HideSCAMeetNow",
        RegValue::Dword(1),
        "Removes the Meet Now shortcut from the notification area on supported builds.",
    ));
    v.push(r(
        "win-disable-snap-suggestions",
        "Turn off snap suggestions",
        Risk::Low,
        Hive::CurrentUser,
        ADV,
        "SnapAssist",
        RegValue::Dword(0),
        "Snapping a window no longer offers other windows to fill the remaining space.",
    ));

    v
}
