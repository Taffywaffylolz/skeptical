//! Privacy preferences. Skeptical never disables Defender, Firewall, UAC,
//! SmartScreen, Secure Boot or TPM, and none of these entries weaken them.

use crate::catalogue::entry::registry;
use crate::model::{Category, Hive, RegValue, Risk, Tweak};

const POLICIES: &str = r"SOFTWARE\Policies\Microsoft\Windows";
const CDM: &str = r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager";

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
        Category::Privacy,
        risk,
        hive,
        path,
        value_name,
        value,
        benefit,
    );
    tweak.tags(&["privacy", "telemetry"])
}

pub fn tweaks() -> Vec<Tweak> {
    let mut v = Vec::new();

    v.push(r("privacy-disable-activity-history", "Turn off activity history", Risk::Low,
        Hive::LocalMachine, &format!(r"{POLICIES}\System"), "EnableActivityFeed",
        RegValue::Dword(0),
        "Windows stops collecting and publishing your app and file activity to your Microsoft account."));
    v.push(r(
        "privacy-disable-activity-publish",
        "Stop publishing activities",
        Risk::Low,
        Hive::LocalMachine,
        &format!(r"{POLICIES}\System"),
        "PublishUserActivities",
        RegValue::Dword(0),
        "Activity entries are not sent to the activity timeline or to Microsoft.",
    ));
    v.push(r(
        "privacy-disable-activity-upload",
        "Stop uploading activities",
        Risk::Low,
        Hive::LocalMachine,
        &format!(r"{POLICIES}\System"),
        "UploadUserActivities",
        RegValue::Dword(0),
        "Prevents device activity from being uploaded to your Microsoft account.",
    ));
    v.push(r(
        "privacy-disable-advertising-id",
        "Turn off the advertising ID",
        Risk::Low,
        Hive::CurrentUser,
        r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo",
        "Enabled",
        RegValue::Dword(0),
        "Apps can no longer read a per-user advertising identifier for targeted ads.",
    ));
    v.push(r(
        "privacy-disable-tailored-experiences",
        "Turn off tailored experiences",
        Risk::Low,
        Hive::CurrentUser,
        r"Software\Microsoft\Windows\CurrentVersion\Privacy",
        "TailoredExperiencesWithDiagnosticDataEnabled",
        RegValue::Dword(0),
        "Microsoft stops using your diagnostic data to personalise tips and recommendations.",
    ));
    v.push(r(
        "privacy-disable-feedback-prompts",
        "Stop Windows feedback prompts",
        Risk::Low,
        Hive::CurrentUser,
        r"Software\Microsoft\Siuf\Rules",
        "NumberOfSIUFInPeriod",
        RegValue::Dword(0),
        "Windows stops asking you to rate the system and send feedback surveys.",
    ));
    v.push(r("privacy-disable-consumer-features", "Turn off consumer experience features", Risk::Low,
        Hive::CurrentUser, CDM, "ContentDeliveryAllowed", RegValue::Dword(0),
        "Stops Windows from delivering rotating consumer content through the content delivery manager."));
    v.push(r(
        "privacy-disable-widgets-data",
        "Limit Widgets data collection",
        Risk::Medium,
        Hive::LocalMachine,
        &format!(r"{POLICIES}\Windows Feeds"),
        "EnableFeeds",
        RegValue::Dword(0),
        "Turns off the news feed that powers the Widgets board for all users.",
    ));
    v.push(r(
        "privacy-disable-online-speech",
        "Turn off online speech recognition",
        Risk::Low,
        Hive::CurrentUser,
        r"Software\Microsoft\Speech_OneCore\Settings\OnlineSpeechPrivacy",
        "HasAccepted",
        RegValue::Dword(0),
        "Dictation and voice features stop sending audio to Microsoft servers.",
    ));
    v.push(r(
        "privacy-disable-inking-personalization",
        "Turn off inking personalization",
        Risk::Low,
        Hive::CurrentUser,
        r"Software\Microsoft\InputPersonalization",
        "RestrictImplicitInkCollection",
        RegValue::Dword(1),
        "Windows stops collecting your handwriting samples to improve recognition.",
    ));
    v.push(r(
        "privacy-disable-text-personalization",
        "Turn off typing personalization",
        Risk::Low,
        Hive::CurrentUser,
        r"Software\Microsoft\InputPersonalization",
        "RestrictImplicitTextCollection",
        RegValue::Dword(1),
        "Windows stops collecting typing snippets for its language and suggestion models.",
    ));
    v.push(r(
        "privacy-disable-contact-harvesting",
        "Stop contact harvesting for handwriting",
        Risk::Low,
        Hive::CurrentUser,
        r"Software\Microsoft\InputPersonalization\TrainedDataStore",
        "HarvestContacts",
        RegValue::Dword(0),
        "The handwriting recognition engine no longer collects contacts for name suggestions.",
    ));
    v.push(r(
        "privacy-disable-speech-model-update",
        "Stop downloading speech model updates",
        Risk::Low,
        Hive::CurrentUser,
        r"Software\Microsoft\Speech_OneCore\Settings\SpeechModelDownload",
        "Enabled",
        RegValue::Dword(0),
        "Windows does not automatically download new speech recognition models.",
    ));
    v.push(r(
        "privacy-disable-location",
        "Turn off location services",
        Risk::Medium,
        Hive::LocalMachine,
        &format!(r"{POLICIES}\LocationAndSensors"),
        "DisableLocation",
        RegValue::Dword(1),
        "Blocks location access for all apps. Maps, weather and Find My Device lose location.",
    ));
    v.push(r(
        "privacy-disable-location-scripting",
        "Block location scripting",
        Risk::Low,
        Hive::LocalMachine,
        &format!(r"{POLICIES}\LocationAndSensors"),
        "DisableLocationScripting",
        RegValue::Dword(1),
        "Scripts and web pages can no longer request the device location.",
    ));
    v.push(r(
        "privacy-disable-app-diagnostics",
        "Turn off app diagnostic data",
        Risk::Low,
        Hive::CurrentUser,
        r"Software\Microsoft\Windows\CurrentVersion\Privacy",
        "AppDiagnosticDataEnabled",
        RegValue::Dword(0),
        "Apps stop receiving detailed diagnostic data about the device.",
    ));
    v.push(r(
        "privacy-disable-typing-insights",
        "Turn off typing insights",
        Risk::Low,
        Hive::CurrentUser,
        r"Software\Microsoft\Input\Settings",
        "InsightsEnabled",
        RegValue::Dword(0),
        "Windows stops improving typing suggestions from your usage patterns.",
    ));
    v.push(r(
        "privacy-disable-settings-sync",
        "Turn off settings sync",
        Risk::Medium,
        Hive::LocalMachine,
        &format!(r"{POLICIES}\SettingSync"),
        "DisableSettingSync",
        RegValue::Dword(2),
        "Windows stops syncing themes, passwords and preferences to your Microsoft account.",
    ));
    v.push(r(
        "privacy-disable-find-my-device",
        "Turn off Find My Device",
        Risk::Low,
        Hive::LocalMachine,
        &format!(r"{POLICIES}\FindMyDevice"),
        "AllowFindMyDevice",
        RegValue::Dword(0),
        "Your device stops sharing its location with your Microsoft account.",
    ));
    v.push(r(
        "privacy-disable-camera-global",
        "Deny camera access for all apps",
        Risk::Medium,
        Hive::LocalMachine,
        &format!(r"{POLICIES}\AppPrivacy"),
        "LetAppsAccessCamera",
        RegValue::Dword(2),
        "No app can use the camera until this policy is reverted. Video calls stop working.",
    ));
    v.push(r("privacy-disable-microphone-global", "Deny microphone access for all apps", Risk::Medium,
        Hive::LocalMachine, &format!(r"{POLICIES}\AppPrivacy"), "LetAppsAccessMicrophone",
        RegValue::Dword(2),
        "No app can use the microphone until this policy is reverted. Calls and voice chat stop working."));
    v.push(r(
        "privacy-disable-location-global",
        "Deny location access for all apps",
        Risk::Medium,
        Hive::LocalMachine,
        &format!(r"{POLICIES}\AppPrivacy"),
        "LetAppsAccessLocation",
        RegValue::Dword(2),
        "Blocks location for every app and service that uses the consent store.",
    ));
    v.push(r(
        "privacy-deny-account-info",
        "Deny apps access to account information",
        Risk::Low,
        Hive::LocalMachine,
        &format!(r"{POLICIES}\AppPrivacy"),
        "LetAppsAccessAccountInfo",
        RegValue::Dword(2),
        "Apps can no longer read your name, picture and account type without a prompt.",
    ));
    v.push(r(
        "privacy-deny-contacts",
        "Deny apps access to contacts",
        Risk::Low,
        Hive::LocalMachine,
        &format!(r"{POLICIES}\AppPrivacy"),
        "LetAppsAccessContacts",
        RegValue::Dword(2),
        "Apps cannot read the People contacts list.",
    ));
    v.push(r(
        "privacy-deny-calendar",
        "Deny apps access to the calendar",
        Risk::Low,
        Hive::LocalMachine,
        &format!(r"{POLICIES}\AppPrivacy"),
        "LetAppsAccessCalendar",
        RegValue::Dword(2),
        "Apps cannot read or write calendar entries.",
    ));
    v.push(r(
        "privacy-deny-messages",
        "Deny apps access to messages",
        Risk::Low,
        Hive::LocalMachine,
        &format!(r"{POLICIES}\AppPrivacy"),
        "LetAppsAccessMessaging",
        RegValue::Dword(2),
        "Apps cannot read or send SMS and chat messages.",
    ));
    v.push(r(
        "privacy-deny-phone-calls",
        "Deny apps access to phone calls",
        Risk::Low,
        Hive::LocalMachine,
        &format!(r"{POLICIES}\AppPrivacy"),
        "LetAppsAccessPhone",
        RegValue::Dword(2),
        "Apps cannot start calls or read call history through the privacy API.",
    ));
    v.push(r(
        "privacy-deny-call-history",
        "Deny apps access to call history",
        Risk::Low,
        Hive::LocalMachine,
        &format!(r"{POLICIES}\AppPrivacy"),
        "LetAppsAccessCallHistory",
        RegValue::Dword(2),
        "Apps cannot read the device call history.",
    ));
    v.push(r(
        "privacy-deny-tasks",
        "Deny apps access to tasks",
        Risk::Low,
        Hive::LocalMachine,
        &format!(r"{POLICIES}\AppPrivacy"),
        "LetAppsAccessTasks",
        RegValue::Dword(2),
        "Apps cannot read or change tasks shared with Windows.",
    ));
    v.push(r(
        "privacy-deny-documents",
        "Deny apps access to the documents library",
        Risk::Low,
        Hive::LocalMachine,
        &format!(r"{POLICIES}\AppPrivacy"),
        "LetAppsAccessDocumentsLibrary",
        RegValue::Dword(2),
        "Store apps cannot read the Documents library without a file picker.",
    ));
    v.push(r(
        "privacy-deny-pictures",
        "Deny apps access to the pictures library",
        Risk::Low,
        Hive::LocalMachine,
        &format!(r"{POLICIES}\AppPrivacy"),
        "LetAppsAccessPicturesLibrary",
        RegValue::Dword(2),
        "Store apps cannot read the Pictures library without a file picker.",
    ));
    v.push(r(
        "privacy-deny-videos",
        "Deny apps access to the videos library",
        Risk::Low,
        Hive::LocalMachine,
        &format!(r"{POLICIES}\AppPrivacy"),
        "LetAppsAccessVideosLibrary",
        RegValue::Dword(2),
        "Store apps cannot read the Videos library without a file picker.",
    ));
    v.push(r("privacy-deny-broad-file-access", "Deny broad file system access", Risk::Medium,
        Hive::LocalMachine, &format!(r"{POLICIES}\AppPrivacy"), "LetAppsAccessBroadFileSystemAccess",
        RegValue::Dword(2),
        "Store apps lose the broad file system capability. Apps that save outside their sandbox may stop working."));
    v.push(r(
        "privacy-deny-radios",
        "Deny apps control of radios",
        Risk::Low,
        Hive::LocalMachine,
        &format!(r"{POLICIES}\AppPrivacy"),
        "LetAppsAccessRadios",
        RegValue::Dword(2),
        "Apps cannot switch Bluetooth or Wi-Fi radios on and off.",
    ));
    v.push(r(
        "privacy-deny-eye-tracker",
        "Deny apps access to the eye tracker",
        Risk::Low,
        Hive::LocalMachine,
        &format!(r"{POLICIES}\AppPrivacy"),
        "LetAppsAccessGazeInput",
        RegValue::Dword(2),
        "Apps cannot use eye-tracking hardware.",
    ));
    v.push(r(
        "privacy-disable-voice-activation",
        "Turn off voice activation for apps",
        Risk::Low,
        Hive::LocalMachine,
        &format!(r"{POLICIES}\AppPrivacy"),
        "LetAppsActivateWithVoice",
        RegValue::Dword(2),
        "Apps cannot listen for their wake phrase above the lock screen.",
    ));
    v.push(r(
        "privacy-disable-voice-above-lock",
        "Block voice activation above the lock screen",
        Risk::Low,
        Hive::LocalMachine,
        &format!(r"{POLICIES}\AppPrivacy"),
        "LetAppsActivateWithVoiceAboveLock",
        RegValue::Dword(2),
        "Voice assistants cannot start while the PC is locked.",
    ));

    v
}
