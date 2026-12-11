//! Scheduled background tasks. Windows Update, Defender, servicing and
//! security tasks are never included.

use crate::catalogue::entry::task;
use crate::model::{Risk, Tweak};

pub fn tweaks() -> Vec<Tweak> {
    let mut v = Vec::new();
    let app_exp = r"\Microsoft\Windows\Application Experience";

    // Application compatibility and telemetry --------------------------------
    v.push(task(
        "task-appraiser",
        "Disable the compatibility appraiser",
        &format!(r"{app_exp}\Microsoft Compatibility Appraiser"),
        Risk::Low,
        "Stops the scheduled scan that inventories applications for Microsoft compatibility data.",
        "Windows keeps the compatibility data it already has; existing programs are not affected.",
    ));
    v.push(task(
        "task-program-data-updater",
        "Disable the Program Data Updater",
        &format!(r"{app_exp}\ProgramDataUpdater"),
        Risk::Low,
        "Stops the task that sends program usage data used for compatibility decisions.",
        "It runs at idle and is purely diagnostic.",
    ));
    v.push(task(
        "task-startup-app-task",
        "Disable StartupAppTask",
        &format!(r"{app_exp}\StartupAppTask"),
        Risk::Low,
        "Stops a task that evaluates start-up applications after every logon.",
        "Start-up apps still run. Only the telemetry evaluation stops.",
    ));
    v.push(task(
        "task-pca-patch",
        "Disable the PCA patch database task",
        &format!(r"{app_exp}\PcaPatchDbTask"),
        Risk::Low,
        "Stops a periodic Program Compatibility Assistant patch database update.",
        "Compatibility shims already installed remain in place.",
    ));
    v.push(task(
        "task-sdb-merge",
        "Disable the shim database merge task",
        &format!(r"{app_exp}\SdbinstMergeDbTask"),
        Risk::Low,
        "Stops the scheduled merge of compatibility shim databases.",
        "Installed shims stay active; new shims may wait for the next manual merge.",
    ));

    // Customer experience ----------------------------------------------------
    v.push(task(
        "task-ceip-consolidator",
        "Disable CEIP Consolidator",
        r"\Microsoft\Windows\Customer Experience Improvement Program\Consolidator",
        Risk::Low,
        "Stops the Customer Experience Improvement Program upload task.",
        "Windows telemetry that depends on CEIP is not sent from this task.",
    ));
    v.push(task(
        "task-ceip-kernel",
        "Disable Kernel CEIP",
        r"\Microsoft\Windows\Customer Experience Improvement Program\KernelCeipTask",
        Risk::Low,
        "Stops kernel usage data from being collected for CEIP.",
        "Kernel behaviour and crash handling are unchanged.",
    ));
    v.push(task(
        "task-ceip-usb",
        "Disable USB CEIP",
        r"\Microsoft\Windows\Customer Experience Improvement Program\UsbCeip",
        Risk::Low,
        "Stops USB device usage reporting to the Customer Experience Improvement Program.",
        "USB devices continue to work normally.",
    ));
    v.push(task(
        "task-feedback-dmclient",
        "Disable the feedback client",
        r"\Microsoft\Windows\Feedback\Siuf\DmClient",
        Risk::Low,
        "Stops the task that collects feedback prompts and question data.",
        "The Feedback Hub still works when you open it yourself.",
    ));
    v.push(task(
        "task-feedback-download",
        "Disable feedback scenario download",
        r"\Microsoft\Windows\Feedback\Siuf\DmClientOnScenarioDownload",
        Risk::Low,
        "Stops a task that downloads new feedback survey scenarios.",
        "It affects only the feedback prompt system.",
    ));
    v.push(task(
        "task-sqm",
        "Disable SQM tasks",
        r"\Microsoft\Windows\PI\Sqm-Tasks",
        Risk::Low,
        "Stops Software Quality Metrics collection tasks.",
        "SQM data is diagnostic and does not affect system features.",
    ));

    // Autochk and disk diagnostics ------------------------------------------
    v.push(task(
        "task-autochk-proxy",
        "Disable the Autochk proxy task",
        r"\Microsoft\Windows\Autochk\Proxy",
        Risk::Low,
        "Stops a scheduled task that checks volume state for Autochk.",
        "Boot-time disk checks that Windows schedules explicitly still run.",
    ));
    v.push(task(
        "task-disk-diag-data",
        "Disable disk diagnostic data collection",
        r"\Microsoft\Windows\DiskDiagnostic\Microsoft-Windows-DiskDiagnosticDataCollector",
        Risk::Low,
        "Stops periodic SMART and disk diagnostic data collection for Microsoft.",
        "Skeptical's own disk health view still reads SMART data on demand.",
    ));
    v.push(task(
        "task-disk-diag-resolver",
        "Disable disk diagnostic resolver",
        r"\Microsoft\Windows\DiskDiagnostic\Microsoft-Windows-DiskDiagnosticResolver",
        Risk::Low,
        "Stops the task that resolves disk diagnostic reports.",
        "Disk failures still trigger Windows notifications.",
    ));

    // Error reporting and diagnostics --------------------------------------
    v.push(task(
        "task-wer-queue",
        "Disable Windows Error Reporting queue",
        r"\Microsoft\Windows\Windows Error Reporting\QueueReporting",
        Risk::Low,
        "Stops the scheduled upload of queued Windows error reports.",
        "Local crash reports remain available for troubleshooting.",
    ));
    v.push(task(
        "task-wdi-resolution",
        "Disable WDI ResolutionHost",
        r"\Microsoft\Windows\WDI\ResolutionHost",
        Risk::Low,
        "Stops a Windows Diagnostic Infrastructure resolution host task.",
        "On-demand troubleshooters still start their own diagnostics.",
    ));
    v.push(task(
        "task-power-efficiency",
        "Disable the power efficiency analysis",
        r"\Microsoft\Windows\Power Efficiency Diagnostics\AnalyzeSystem",
        Risk::Low,
        "Stops the scheduled energy report that writes a power efficiency trace.",
        "You can still run powercfg /energy manually.",
    ));
    v.push(task(
        "task-memory-diagnostic",
        "Disable the full memory diagnostic schedule",
        r"\Microsoft\Windows\MemoryDiagnostic\RunFullMemoryDiagnostic",
        Risk::Medium,
        "Stops Windows from scheduling a full memory test automatically.",
        "You can still run Windows Memory Diagnostic from Start when you suspect faulty RAM.",
    ));
    v.push(task(
        "task-memory-events",
        "Disable memory diagnostic event collection",
        r"\Microsoft\Windows\MemoryDiagnostic\ProcessMemoryDiagnosticEvents",
        Risk::Low,
        "Stops a task that records process memory usage for diagnostics.",
        "No memory is freed or changed; only reporting stops.",
    ));
    v.push(task(
        "task-errors-update",
        "Disable error details update",
        r"\Microsoft\Windows\Error Details\EnableErrorDetailsUpdate",
        Risk::Low,
        "Stops updating optional error-details content.",
        "Error dialogs still show their standard text.",
    ));
    v.push(task(
        "task-end-of-support-1",
        "Disable end-of-support notice 1",
        r"\Microsoft\Windows\End Of Support\Notify1",
        Risk::Low,
        "Stops the first Windows end-of-support notification task.",
        "Windows Update still tells you when a release reaches end of support.",
    ));
    v.push(task(
        "task-end-of-support-2",
        "Disable end-of-support notice 2",
        r"\Microsoft\Windows\End Of Support\Notify2",
        Risk::Low,
        "Stops the second end-of-support notification task.",
        "This only removes a scheduled notice, not updates.",
    ));

    // Cloud, feedback and app data -----------------------------------------
    v.push(task(
        "task-cloud-experience",
        "Disable CloudExperienceHost maintenance",
        r"\Microsoft\Windows\CloudExperienceHost\CreateObjectTask",
        Risk::Low,
        "Stops a maintenance task that creates cloud-experience host objects.",
        "Windows sign-in and account features are not removed.",
    ));
    v.push(task(
        "task-cleanup-temp-state",
        "Disable automatic temporary-state cleanup",
        r"\Microsoft\Windows\ApplicationData\CleanupTemporaryState",
        Risk::Medium,
        "Stops a scheduled cleanup of temporary application state.",
        "Skeptical's Cleanup page can remove temporary files when you ask it to.",
    ));
    v.push(task(
        "task-ds-cleanup",
        "Disable device-service cleanup",
        r"\Microsoft\Windows\ApplicationData\DsSvcCleanup",
        Risk::Low,
        "Stops a scheduled cleanup of device service data.",
        "Device setup still works; only the automatic cleanup stops.",
    ));
    v.push(task("task-reconcile-features", "Disable feature reconciliation",
        r"\Microsoft\Windows\ApplicationData\ReconcileFeatures", Risk::Medium,
        "Stops a task that reconciles optional feature state after updates.",
        "Windows can still reconcile features during servicing. Keep this enabled on PCs that change Windows editions."));
    v.push(task(
        "task-uninstall-device",
        "Disable stale device removal task",
        r"\Microsoft\Windows\ApplicationData\UninstallDeviceTask",
        Risk::Low,
        "Stops a task that removes device entries Windows considers stale.",
        "Old device records may stay in Device Manager.",
    ));
    v.push(task(
        "task-one-settings",
        "Disable OneSettings refresh",
        r"\Microsoft\Windows\Flighting\OneSettings\RefreshCache",
        Risk::Low,
        "Stops refreshing the OneSettings configuration cache used for staged feature experiments.",
        "Windows Update and security settings are not changed.",
    ));
    v.push(task(
        "task-speech-download",
        "Disable speech model downloads",
        r"\Microsoft\Windows\Speech\SpeechModelDownloadTask",
        Risk::Low,
        "Stops automatic downloads of new speech recognition models.",
        "Installed speech models remain available.",
    ));
    v.push(task(
        "task-state-repository",
        "Disable State Repository maintenance",
        r"\Microsoft\Windows\State Repository\MaintenanceTasks",
        Risk::Medium,
        "Stops periodic maintenance of the Windows state repository database.",
        "Long-term, disabling this can slow down some system database operations.",
    ));
    v.push(task(
        "task-update-notification",
        "Disable update notification helper",
        r"\Microsoft\Windows\UNP\RunUpdateNotificationMgr",
        Risk::Low,
        "Stops a task that displays update-related notifications.",
        "Windows Update still installs updates; only this notification helper stops.",
    ));

    // Feedback, maps, locations --------------------------------------------
    v.push(task(
        "task-location-notifications",
        "Disable location notifications",
        r"\Microsoft\Windows\Location\Notifications",
        Risk::Low,
        "Stops a task that shows location-related notifications.",
        "Apps that request location still work if the permission is allowed.",
    ));
    v.push(task(
        "task-maps-toast",
        "Disable Maps toast task",
        r"\Microsoft\Windows\Maps\MapsToastTask",
        Risk::Low,
        "Stops the Maps app from scheduling promotional toast messages.",
        "Maps itself continues to work.",
    ));
    v.push(task(
        "task-maps-update",
        "Disable Maps content update",
        r"\Microsoft\Windows\Maps\MapsUpdateTask",
        Risk::Low,
        "Stops automatic Maps content updates.",
        "You can update offline maps manually in the Maps app.",
    ));
    v.push(task(
        "task-maps-mno",
        "Disable mobile broadband metadata parser",
        r"\Microsoft\Windows\Mobile Broadband Accounts\MNO Metadata Parser",
        Risk::Low,
        "Stops a task that parses mobile operator metadata.",
        "It only matters for cellular mobile broadband accounts.",
    ));
    v.push(task(
        "task-family-monitor",
        "Disable Family Safety monitor",
        r"\Microsoft\Windows\Shell\FamilySafetyMonitor",
        Risk::Low,
        "Stops a task that initialises Family Safety monitoring.",
        "Family Safety still works when you open the app, but its background check stops.",
    ));
    v.push(task(
        "task-family-refresh",
        "Disable Family Safety refresh",
        r"\Microsoft\Windows\Shell\FamilySafetyRefreshTask",
        Risk::Low,
        "Stops the periodic Family Safety settings refresh.",
        "Parental control changes may take longer to apply.",
    ));

    // Maintenance tasks -----------------------------------------------------
    v.push(task(
        "task-winsat",
        "Disable the WinSAT assessment",
        r"\Microsoft\Windows\Maintenance\WinSAT",
        Risk::Low,
        "Stops the scheduled Windows Experience Index assessment.",
        "The score is diagnostic only; no optimisation depends on it.",
    ));
    v.push(task(
        "task-proactive-scan",
        "Disable proactive Chkdsk scan",
        r"\Microsoft\Windows\Chkdsk\ProactiveScan",
        Risk::Medium,
        "Stops periodic proactive volume checks that can keep a disk busy at idle.",
        "Manual chkdsk and boot-time checks still work. Disk problems may be found later.",
    ));
    v.push(task("task-winre-verify", "Disable WinRE verification",
        r"\Microsoft\Windows\RecoveryEnvironment\VerifyWinRE", Risk::Medium,
        "Stops the periodic check that verifies the recovery environment.",
        "Windows Recovery Environment remains installed; you should verify it manually after major updates."));
    v.push(task("task-component-cleanup", "Disable scheduled component cleanup",
        r"\Microsoft\Windows\Servicing\StartComponentCleanup", Risk::Medium,
        "Stops the automatic servicing component cleanup.",
        "The WinSxS component store keeps more old update data, which increases disk use. Keep this enabled on small SSDs."));
    v.push(task(
        "task-disk-silent-cleanup",
        "Disable silent Disk Cleanup",
        r"\Microsoft\Windows\DiskCleanup\SilentCleanup",
        Risk::Medium,
        "Stops the low-disk automatic cleanup task.",
        "Temporary files can accumulate. Storage Sense or the Cleanup page can replace it.",
    ));
    v.push(task(
        "task-offline-background",
        "Disable Offline Files background sync",
        r"\Microsoft\Windows\Offline Files\Background Synchronization",
        Risk::Low,
        "Stops offline file background synchronisation.",
        "Only PCs that use Offline Files are affected.",
    ));
    v.push(task(
        "task-offline-logon",
        "Disable Offline Files logon sync",
        r"\Microsoft\Windows\Offline Files\Logon Synchronization",
        Risk::Low,
        "Stops Offline Files synchronisation at logon.",
        "Offline files can still be synchronised manually.",
    ));
    v.push(task("task-registry-idle", "Disable registry idle backup",
        r"\Microsoft\Windows\Registry\RegIdleBackup", Risk::Medium,
        "Stops the periodic background backup of registry hives.",
        "Registry hive backup data is useful for recovery. Keep this enabled unless disk writes matter more."));
    v.push(task(
        "task-file-history",
        "Disable File History maintenance",
        r"\Microsoft\Windows\FileHistory\File History (maintenance mode)",
        Risk::Low,
        "Stops scheduled File History maintenance.",
        "Existing File History backups remain; new scheduled maintenance stops.",
    ));
    v.push(task(
        "task-calibration",
        "Disable display colour calibration loader",
        r"\Microsoft\Windows\WindowsColorSystem\Calibration Loader",
        Risk::Low,
        "Stops a task that reloads display colour calibration.",
        "Custom monitor profiles may not reload automatically after a display change.",
    ));
    v.push(task(
        "task-net-trace",
        "Disable network trace gathering",
        r"\Microsoft\Windows\NetTrace\GatherNetworkInfo",
        Risk::Low,
        "Stops a task that gathers network diagnostic traces.",
        "Network diagnostics can still be started manually.",
    ));
    v.push(task(
        "task-device-metadata",
        "Disable device metadata refresh",
        r"\Microsoft\Windows\Device Setup\Metadata Refresh",
        Risk::Low,
        "Stops periodic downloads of device metadata.",
        "Device icons and descriptions may come from local data only.",
    ));
    v.push(task(
        "task-device-info",
        "Disable device information collection",
        r"\Microsoft\Windows\Device Information\Device",
        Risk::Low,
        "Stops the device information task that feeds Windows telemetry.",
        "Drivers and devices continue to work.",
    ));
    v.push(task(
        "task-disk-footprint-diag",
        "Disable disk footprint diagnostics",
        r"\Microsoft\Windows\DiskFootprint\Diagnostics",
        Risk::Low,
        "Stops periodic disk footprint analysis.",
        "Storage Sense remains available through its own task.",
    ));
    v.push(task("task-storage-sense", "Disable the Storage Sense task",
        r"\Microsoft\Windows\DiskFootprint\StorageSense", Risk::Medium,
        "Stops the scheduled Storage Sense cleanup.",
        "Automatic temporary-file cleanup stops. Clean files manually or keep Storage Sense enabled."));
    v.push(task(
        "task-edp-policy",
        "Disable Enterprise Data Protection policy task",
        r"\Microsoft\Windows\EDP\EDP Policy Manager",
        Risk::Low,
        "Stops an enterprise data-protection policy refresh task.",
        "Only devices managed with EDP policies are affected.",
    ));
    v.push(task(
        "task-language-sync",
        "Disable language settings synchronisation",
        r"\Microsoft\Windows\International\Synchronize Language Settings",
        Risk::Low,
        "Stops language settings from being synchronised in the background.",
        "You can still change language settings manually.",
    ));
    v.push(task(
        "task-pnp-reboot",
        "Disable plug and play reboot task",
        r"\Microsoft\Windows\Plug and Play\Device Install Reboot Required",
        Risk::Low,
        "Stops a task that reports when a device install needs a reboot.",
        "Windows still reports pending restarts through its usual prompts.",
    ));
    v.push(task(
        "task-removal-tools",
        "Disable Malicious Software Removal Tool task",
        r"\Microsoft\Windows\RemovalTools\MRT_HB",
        Risk::Medium,
        "Stops the scheduled MSRT run.",
        "MSRT is a post-infection scanner, not real-time protection. Defender is not changed.",
    ));
    v.push(task(
        "task-settings-upload",
        "Disable settings sync upload",
        r"\Microsoft\Windows\SettingSync\BackgroundUploadTask",
        Risk::Low,
        "Stops the background settings-synchronisation upload.",
        "Settings stay local; existing synced settings are not deleted.",
    ));
    v.push(task(
        "task-settings-network",
        "Disable settings sync on network change",
        r"\Microsoft\Windows\SettingSync\NetworkStateChangeTask",
        Risk::Low,
        "Stops settings synchronisation triggered by network changes.",
        "Other sync mechanisms may still run.",
    ));
    v.push(task(
        "task-space-agent",
        "Disable Storage Spaces agent",
        r"\Microsoft\Windows\SpacePort\SpaceAgentTask",
        Risk::Low,
        "Stops a Storage Spaces background management task.",
        "Only PCs using Storage Spaces are affected. Manage pools from the Storage settings page.",
    ));
    v.push(task(
        "task-space-manager",
        "Disable Storage Spaces manager",
        r"\Microsoft\Windows\SpacePort\SpaceManagerTask",
        Risk::Low,
        "Stops the Storage Spaces management task.",
        "Storage pools still mount; management tasks can run when the page is opened.",
    ));
    v.push(task(
        "task-tiers-init",
        "Disable storage tier initialisation",
        r"\Microsoft\Windows\Storage Tiers Management\Storage Tiers Management Initialization",
        Risk::Low,
        "Stops automatic storage-tier optimisation setup.",
        "Only Storage Spaces tiered volumes use this task.",
    ));
    v.push(task(
        "task-tiers-optimize",
        "Disable storage tier optimisation",
        r"\Microsoft\Windows\Storage Tiers Management\Storage Tiers Optimization",
        Risk::Low,
        "Stops scheduled movement of data between storage tiers.",
        "Tiered volumes keep their current data placement.",
    ));
    v.push(task(
        "task-sysmain-hybrid",
        "Disable hybrid drive cache prepopulation",
        r"\Microsoft\Windows\Sysmain\HybridDriveCachePrepopulate",
        Risk::Low,
        "Stops prepopulating the cache of hybrid drives.",
        "The drive still works; cached launch behaviour may change.",
    ));
    v.push(task(
        "task-sysmain-db",
        "Disable SysMain database sync",
        r"\Microsoft\Windows\Sysmain\ResPriStaticDbSync",
        Risk::Low,
        "Stops a periodic SysMain database write.",
        "Only SysMain's prefetch bookkeeping is affected.",
    ));
    v.push(task(
        "task-sysmain-swap",
        "Disable SysMain swap assessment",
        r"\Microsoft\Windows\Sysmain\WsSwapAssessmentTask",
        Risk::Low,
        "Stops SysMain's working-set swap assessment.",
        "Memory management continues normally.",
    ));
    v.push(task(
        "task-upnp-config",
        "Disable UPnP host configuration task",
        r"\Microsoft\Windows\UPnP\UPnPHostConfig",
        Risk::Low,
        "Stops a task that updates UPnP host configuration.",
        "UPnP devices still work when the UPnP host service runs.",
    ));
    v.push(task(
        "task-workplace-join",
        "Disable automatic workplace join",
        r"\Microsoft\Windows\Workplace Join\Automatic-Device-Join",
        Risk::Low,
        "Stops automatic workplace join for domain and MDM enrolment.",
        "Managed PCs should keep this enabled.",
    ));
    v.push(task(
        "task-windows-backup",
        "Disable backup configuration notification",
        r"\Microsoft\Windows\WindowsBackup\ConfigNotification",
        Risk::Low,
        "Stops a task that shows File History backup reminders.",
        "You can still open File History manually.",
    ));
    v.push(task(
        "task-diagnosis",
        "Disable scheduled diagnosis",
        r"\Microsoft\Windows\Diagnosis\Scheduled",
        Risk::Low,
        "Stops the scheduled Windows diagnostic task.",
        "Troubleshooters still run when you open them.",
    ));
    v.push(task(
        "task-cache-task",
        "Disable WinINet cache maintenance",
        r"\Microsoft\Windows\Wininet\CacheTask",
        Risk::Low,
        "Stops the periodic maintenance of the WinINet cache.",
        "Web caches can grow until an application or cleanup removes them.",
    ));
    v.push(task(
        "task-xbl-save",
        "Disable Xbox cloud save task",
        r"\Microsoft\XblGameSave\XblGameSaveTask",
        Risk::Low,
        "Stops the scheduled Xbox cloud-save synchronisation.",
        "Xbox games may not upload saves until the service is started.",
    ));
    v.push(task(
        "task-xbl-save-logon",
        "Disable Xbox cloud save at logon",
        r"\Microsoft\XblGameSave\XblGameSaveTaskLogon",
        Risk::Low,
        "Stops the logon-time cloud-save check for Xbox games.",
        "Games that need Xbox saves start the service when launched.",
    ));
    v.push(task(
        "task-appid-policy",
        "Disable AppID policy converter",
        r"\Microsoft\Windows\AppID\PolicyConverter",
        Risk::Low,
        "Stops a task that converts application policy data for AppLocker and SmartLocker.",
        "Only managed AppLocker environments use it.",
    ));
    v.push(task(
        "task-appid-publisher",
        "Disable verified publisher store check",
        r"\Microsoft\Windows\AppID\VerifiedPublisherCertStoreCheck",
        Risk::Low,
        "Stops a periodic certificate store verification task.",
        "Code signing verification still happens when an application runs.",
    ));
    v.push(task(
        "task-clip-license",
        "Disable Clip license validation",
        r"\Microsoft\Windows\Clip\License Validation",
        Risk::Low,
        "Stops a scheduled license validation for the Clip service.",
        "Only server licensing scenarios use it.",
    ));
    v.push(task(
        "task-cert-aik",
        "Disable certificate AIK enrollment",
        r"\Microsoft\Windows\CertificateServicesClient\AikCertEnrollTask",
        Risk::Low,
        "Stops automatic attestation identity certificate enrollment.",
        "TPM-based security remains active; enterprise certificate services may need it.",
    ));
    v.push(task(
        "task-cert-crypto",
        "Disable certificate crypto task",
        r"\Microsoft\Windows\CertificateServicesClient\CryptoTask",
        Risk::Low,
        "Stops a periodic certificate cryptography maintenance task.",
        "Certificate validation at use time is not affected.",
    ));
    v.push(task(
        "task-media-sharing",
        "Disable media library sharing update",
        r"\Microsoft\Windows\Windows Media Sharing\UpdateLibrary",
        Risk::Low,
        "Stops updating the shared Windows Media library.",
        "Only media library sharing is affected.",
    ));

    v
}
