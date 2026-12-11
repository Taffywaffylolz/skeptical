//! Windows-wide capability permissions. Per-app choices remain in Settings.

use crate::catalogue::entry::capability;
use crate::model::Tweak;

pub fn tweaks() -> Vec<Tweak> {
    let mut v = Vec::new();
    v.push(capability(
        "privacy-capability-camera-deny",
        "Deny camera access for all apps",
        "webcam",
        false,
        "No app receives camera access without changing this setting back.",
        "This is the same master switch as Settings > Privacy > Camera.",
    ));
    v.push(capability(
        "privacy-capability-microphone-deny",
        "Deny microphone access for all apps",
        "microphone",
        false,
        "No app receives microphone access while this is set.",
        "This is the same master switch as Settings > Privacy > Microphone.",
    ));
    v.push(capability(
        "privacy-capability-location-deny",
        "Deny location access for all apps",
        "location",
        false,
        "Apps cannot read your device location.",
        "Maps and weather apps stop receiving coordinates.",
    ));
    v.push(capability(
        "privacy-capability-contacts-deny",
        "Deny contacts access for all apps",
        "contacts",
        false,
        "Apps cannot read the People contact list.",
        "The People app keeps its local data; other apps lose access.",
    ));
    v.push(capability(
        "privacy-capability-calendar-deny",
        "Deny calendar access for all apps",
        "appointments",
        false,
        "Apps cannot read or write calendar entries.",
        "The Calendar app keeps its local data; other apps lose access.",
    ));
    v.push(capability(
        "privacy-capability-email-deny",
        "Deny email access for all apps",
        "email",
        false,
        "Apps cannot read email through the Windows privacy API.",
        "Windows Mail uses its own account permissions; this affects the shared API.",
    ));
    v.push(capability(
        "privacy-capability-phone-deny",
        "Deny phone call access for all apps",
        "phoneCall",
        false,
        "Apps cannot start calls or read call history through the public API.",
        "This applies to cellular devices and connected phones.",
    ));
    v.push(capability(
        "privacy-capability-notifications-deny",
        "Deny notification listener access",
        "userNotificationListener",
        false,
        "Apps cannot read the notification stream from other apps.",
        "This closes a common way for utilities to collect message previews.",
    ));
    v.push(capability(
        "privacy-capability-radios-deny",
        "Deny app control of wireless radios",
        "radios",
        false,
        "Apps cannot switch Bluetooth or Wi-Fi on and off.",
        "Windows and the Settings app keep full radio control.",
    ));
    v.push(capability(
        "privacy-capability-filesystem-deny",
        "Deny broad file system access for apps",
        "broadFileSystemAccess",
        false,
        "Store apps lose permission to read the whole file system.",
        "Apps that save outside their library without a file picker can fail.",
    ));
    v
}
