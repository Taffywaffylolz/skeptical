//! Curated service configuration. Core security, networking, audio, storage
//! and update services are deliberately absent and cannot appear here.

use crate::catalogue::entry::service;
use crate::model::{Risk, ServiceStart, Tweak};

fn d(id: &str, display: &str, name: &str, risk: Risk, benefit: &str, detail: &str) -> Tweak {
    service(
        id,
        display,
        name,
        ServiceStart::Disabled,
        risk,
        benefit,
        detail,
    )
}

fn m(id: &str, display: &str, name: &str, risk: Risk, benefit: &str, detail: &str) -> Tweak {
    service(
        id,
        display,
        name,
        ServiceStart::Manual,
        risk,
        benefit,
        detail,
    )
}

pub fn tweaks() -> Vec<Tweak> {
    let mut v = Vec::new();

    v.push(d("svc-diagtrack", "Disable Connected User Experiences and Telemetry", "DiagTrack",
        Risk::Medium, "Removes a background telemetry service that wakes periodically.",
        "The service collects diagnostic and usage events. Windows Update and Defender do not depend on it."));
    v.push(d("svc-dmwappush", "Disable WAP Push Message Routing", "dmwappushservice",
        Risk::Low, "Removes an old mobile-messaging telemetry service.",
        "It routes WAP push messages and collects device-management events. Desktop PCs rarely use it."));
    v.push(m("svc-wsearch", "Set Windows Search to Manual", "WSearch",
        Risk::Medium, "The search indexer stops running until something asks for it, reducing idle disk and CPU use.",
        "Windows Search slows down file searches when the service is not running. Outlook search can also be affected."));
    v.push(d("svc-sysmain", "Disable SysMain (Superfetch)", "SysMain",
        Risk::Low, "Stops the prefetch service, which is of little use on modern solid-state drives.",
        "On a hard drive, SysMain helps launch frequently used programs faster. The benefit depends on your storage type."));
    v.push(d(
        "svc-fax",
        "Disable the Fax service",
        "Fax",
        Risk::Low,
        "Removes an idle fax service and its background device watcher.",
        "Only fax modems use this service. Printing and scanning are not affected.",
    ));
    v.push(d(
        "svc-remote-registry",
        "Disable Remote Registry",
        "RemoteRegistry",
        Risk::Low,
        "Closes a remote registry access path that is unnecessary on a personal PC.",
        "Remote management tools and some enterprise inventory agents need this service.",
    ));
    v.push(d("svc-remote-access", "Disable Remote Access Connection Manager", "RemoteAccess",
        Risk::Low, "Removes an idle dial-up and VPN routing service.",
        "Windows VPN clients that use the older Demand Dial interface may need it. Remote Desktop does not."));
    v.push(d(
        "svc-ics",
        "Disable Internet Connection Sharing",
        "SharedAccess",
        Risk::Low,
        "Stops the ICS service that shares one connection with other devices.",
        "Mobile hotspot and ICS are not available while the service is disabled.",
    ));
    v.push(m(
        "svc-ssdp",
        "Set SSDP Discovery to Manual",
        "SSDPSRV",
        Risk::Low,
        "Stops the SSDP discovery listener when no local media device needs it.",
        "DLNA and UPnP discovery in media players can start the service again.",
    ));
    v.push(m(
        "svc-upnphost",
        "Set UPnP Device Host to Manual",
        "upnphost",
        Risk::Low,
        "UPnP device hosting starts only when a program requests it.",
        "Media streaming and some network devices need the service while they are in use.",
    ));
    v.push(m(
        "svc-wmpnet",
        "Set Windows Media Player Network Sharing to Manual",
        "WMPNetworkSvc",
        Risk::Low,
        "Stops a media library sharing service that most PCs do not use.",
        "Only Windows Media Player network sharing is affected.",
    ));
    v.push(m(
        "svc-xbl-auth",
        "Set Xbox Live Auth Manager to Manual",
        "XblAuthManager",
        Risk::Medium,
        "Xbox sign-in starts only when a game needs it.",
        "Games that use Xbox Live accounts can start the service automatically.",
    ));
    v.push(m(
        "svc-xbl-save",
        "Set Xbox Live Game Save to Manual",
        "XblGameSave",
        Risk::Low,
        "Cloud game-save sync starts only for Xbox games.",
        "Xbox cloud saves synchronise the next time the service starts.",
    ));
    v.push(m(
        "svc-xbl-gip",
        "Set Xbox Accessory Management to Manual",
        "XboxGipSvc",
        Risk::Low,
        "Stops a background controller management service when no Xbox accessory is used.",
        "Xbox controllers start the service when connected.",
    ));
    v.push(m("svc-xbl-netapi", "Set Xbox Live Networking to Manual", "XboxNetApiSvc",
        Risk::Medium, "Xbox multiplayer networking starts only when a game asks for it.",
        "Some multiplayer games rely on Xbox networking. Set the service back to Automatic if a title cannot find a session."));
    v.push(m(
        "svc-wer",
        "Set Windows Error Reporting to Manual",
        "WerSvc",
        Risk::Low,
        "Error reports are queued only when an application actually crashes.",
        "Crash reporting is slower but still available.",
    ));
    v.push(d("svc-spooler", "Disable the Print Spooler", "Spooler",
        Risk::High, "Removes a long-running print service on a PC without a printer.",
        "Printing and adding printers stop working until the service is set back to Automatic. PrintNightmare history makes this a common hardening step."));
    v.push(m(
        "svc-mapsbroker",
        "Set Downloaded Maps Manager to Manual",
        "MapsBroker",
        Risk::Low,
        "The offline map service starts only when Maps needs it.",
        "Offline maps remain installed.",
    ));
    v.push(m(
        "svc-wallet",
        "Set WalletService to Manual",
        "WalletService",
        Risk::Low,
        "Stops a payment and card service that few desktop apps use.",
        "Microsoft Wallet features start it again on demand.",
    ));
    v.push(m(
        "svc-location",
        "Set Geolocation Service to Manual",
        "lfsvc",
        Risk::Medium,
        "Location tracking starts only when an app asks for it.",
        "The first location request can take a moment while the service starts.",
    ));
    v.push(m(
        "svc-phone",
        "Set Phone Service to Manual",
        "PhoneSvc",
        Risk::Low,
        "Telephony integration starts only when needed.",
        "Your phone link calls may start the service on demand.",
    ));
    v.push(m(
        "svc-tapi",
        "Set Telephony to Manual",
        "TapiSrv",
        Risk::Low,
        "The TAPI telephony service runs only for legacy voice applications.",
        "Modern calling apps use their own network stack and are not affected.",
    ));
    v.push(m(
        "svc-bt-audio",
        "Set Bluetooth Audio Gateway to Manual",
        "BthAvctpSvc",
        Risk::Low,
        "The audio gateway runs only when a Bluetooth headset uses it.",
        "Connecting a Bluetooth headset starts the service automatically.",
    ));
    v.push(m(
        "svc-bt-ag",
        "Set Bluetooth User Service to Manual",
        "BTAGService",
        Risk::Low,
        "Bluetooth audio support starts on demand instead of at boot.",
        "Pairing and audio still work when Windows starts the service.",
    ));
    v.push(m("svc-connectdev", "Set Connected Devices Platform to Manual", "CDPSvc",
        Risk::Medium, "Stops the connected-devices broker from starting with Windows.",
        "Phone Link, shared clipboards and device handoff may need it, and Windows can start it on demand."));
    v.push(m(
        "svc-devicesetup",
        "Set Device Setup Manager to Manual",
        "DsmSvc",
        Risk::Low,
        "Device metadata downloads run only when a device is set up.",
        "Windows can still fetch device metadata when you open Devices in Settings.",
    ));
    v.push(d(
        "svc-push",
        "Disable Windows Push Notifications",
        "WpnService",
        Risk::Medium,
        "Stops the push notification broker, which reduces background network wake-ups.",
        "Live tiles, toast notifications and some Store app sync stop working.",
    ));
    v.push(m(
        "svc-tablet",
        "Set Touch Keyboard service to Manual",
        "TabletInputService",
        Risk::Low,
        "The handwriting and touch keyboard service starts on demand.",
        "Touch keyboard input still works; the first launch may take a moment.",
    ));
    v.push(d(
        "svc-webclient",
        "Disable the WebClient (WebDAV) service",
        "WebClient",
        Risk::Low,
        "Removes a legacy remote-file access path that is a common attack target.",
        "WebDAV shares and some enterprise document systems stop mounting.",
    ));
    v.push(d(
        "svc-trkwks",
        "Disable Distributed Link Tracking",
        "TrkWks",
        Risk::Medium,
        "Stops a background service that tracks links between NTFS files.",
        "Shortcuts may break when files are moved on the same volume.",
    ));
    v.push(d(
        "svc-wcncsvc",
        "Disable Windows Connect Now",
        "wcncsvc",
        Risk::Low,
        "Removes a legacy wireless provisioning service.",
        "Only very old Wi-Fi setup media and Windows Connect Now use it.",
    ));
    v.push(m(
        "svc-wia",
        "Set Windows Image Acquisition to Manual",
        "stisvc",
        Risk::Low,
        "The scanner and camera service starts only when a device needs it.",
        "Scanning and camera import start the service automatically.",
    ));
    v.push(m(
        "svc-sensors",
        "Set Sensor Service to Manual",
        "SensorsSvc",
        Risk::Low,
        "Sensor monitoring starts only when an app requests sensor data.",
        "The first sensor reading may take a moment.",
    ));
    v.push(m(
        "svc-sstp",
        "Set SSTP VPN Service to Manual",
        "SstpSvc",
        Risk::Low,
        "The legacy SSTP VPN service runs only during a VPN connection.",
        "VPN profiles that use SSTP start it automatically.",
    ));
    v.push(d(
        "svc-lmhosts",
        "Disable TCP/IP NetBIOS Helper",
        "lmhosts",
        Risk::Low,
        "Stops NetBIOS name resolution and its background broadcasts.",
        "Legacy NetBIOS name lookups and old workgroup browsing stop working. DNS is unaffected.",
    ));
    v.push(m(
        "svc-pca",
        "Set Program Compatibility Assistant to Manual",
        "PcaSvc",
        Risk::Low,
        "Compatibility checking starts only for legacy programs.",
        "Compatibility shims can still be applied manually.",
    ));
    v.push(d(
        "svc-retaildemo",
        "Disable Retail Demo mode",
        "RetailDemo",
        Risk::Low,
        "Removes a store-demo service that is never used on a personal PC.",
        "It only applies to retail display devices.",
    ));
    v.push(m(
        "svc-wdi-host",
        "Set Diagnostic Service Host to Manual",
        "WdiServiceHost",
        Risk::Low,
        "Diagnostic troubleshooting starts only when Windows runs a troubleshooter.",
        "Standard troubleshooters start the service automatically.",
    ));
    v.push(m(
        "svc-wdi-system",
        "Set Diagnostic System Host to Manual",
        "WdiSystemHost",
        Risk::Low,
        "System diagnostics start on demand instead of at boot.",
        "Troubleshooters can start the service when needed.",
    ));
    v.push(m(
        "svc-mobile-hotspot",
        "Set Mobile Hotspot service to Manual",
        "icssvc",
        Risk::Low,
        "Mobile hotspot starts only when you turn it on.",
        "Mobile hotspot still functions after the service starts.",
    ));
    v.push(m(
        "svc-session-env",
        "Set Remote Desktop Configuration to Manual",
        "SessionEnv",
        Risk::Low,
        "Remote Desktop configuration starts only for a remote session.",
        "This does not disable Remote Desktop. The host service remains available.",
    ));
    v.push(m(
        "svc-umrdp",
        "Set Remote Desktop Services UserMode to Manual",
        "UmRdpService",
        Risk::Low,
        "Remote Desktop driver remapping runs only during a remote session.",
        "Local drives are remapped when a remote session starts.",
    ));
    v.push(m(
        "svc-fdrespub",
        "Set Function Discovery Resource Publication to Manual",
        "FDResPub",
        Risk::Low,
        "Stops publishing this PC for network discovery at boot.",
        "File sharing itself still works when you open a shared folder by name.",
    ));
    v.push(m(
        "svc-fdphost",
        "Set Function Discovery Provider Host to Manual",
        "fdPHost",
        Risk::Low,
        "Function Discovery starts on demand for network devices.",
        "Network discovery can start it again when needed.",
    ));
    v.push(m(
        "svc-wcsplugin",
        "Set Windows Colour System to Manual",
        "WcsPlugInService",
        Risk::Low,
        "Colour calibration plug-ins load only when a colour profile needs them.",
        "Custom monitor profiles still load on demand.",
    ));
    v.push(d(
        "svc-workfolders",
        "Disable Work Folders",
        "WorkFoldersSvc",
        Risk::Low,
        "Removes a corporate file sync service that most users do not run.",
        "Only Work Folders synchronisation is affected.",
    ));
    v.push(m(
        "svc-diagcollector",
        "Set Diagnostics Hub Collector to Manual",
        "diagnosticshub.standardcollector.service",
        Risk::Low,
        "Diagnostic trace collection starts only when a tool asks for it.",
        "Visual Studio and Windows diagnostic tools start it on demand.",
    ));
    v.push(m(
        "svc-dosvc",
        "Set Delivery Optimisation to Manual",
        "DoSvc",
        Risk::Medium,
        "Peer-to-peer update delivery runs only when Windows Update starts it.",
        "Windows Update downloads still work. Delivery Optimisation features may be limited.",
    ));

    v
}
