//! Optional Windows features that are safe to remove when unused. Every change
//! uses DISM and needs a restart. Security features are never listed.

use crate::catalogue::entry::feature;
use crate::model::{Risk, Tweak};

pub fn tweaks() -> Vec<Tweak> {
    let mut v = Vec::new();
    v.push(feature(
        "feature-disable-smb1",
        "Remove the SMB1 protocol",
        "SMB1Protocol",
        false,
        Risk::Medium,
        "Removes the legacy SMB version 1 file-sharing protocol, which is a known attack surface.",
        "Very old NAS devices and Windows XP file shares stop working. Modern SMB2/3 shares are unaffected.",
    ));
    v.push(feature(
        "feature-disable-telnet",
        "Remove the Telnet client",
        "TelnetClient",
        false,
        Risk::Low,
        "The legacy Telnet client is removed from Windows. It sends credentials in clear text.",
        "Use SSH for remote terminals. Nothing else in Windows uses the Telnet client.",
    ));
    v.push(feature(
        "feature-disable-tftp",
        "Remove the TFTP client",
        "TFTP",
        false,
        Risk::Low,
        "Removes the unauthenticated Trivial File Transfer Protocol client.",
        "Network device firmware tools that use TFTP stop working.",
    ));
    v.push(feature(
        "feature-disable-simple-tcp",
        "Remove the Simple TCP/IP services",
        "SimpleTCP",
        false,
        Risk::Low,
        "Removes legacy echo, character generator and daytime services that are rarely used.",
        "Only monitoring tools that rely on these test protocols are affected.",
    ));
    v.push(feature(
        "feature-disable-work-folders",
        "Remove the Work Folders client",
        "WorkFolders-Client",
        false,
        Risk::Low,
        "Removes a sync client for corporate work folders that most users do not have.",
        "Re-enable the feature if your organisation provides Work Folders.",
    ));
    v.push(feature(
        "feature-disable-fax",
        "Remove the Fax service",
        "FaxService",
        false,
        Risk::Low,
        "Removes the Windows fax stack, including its drivers and service.",
        "Fax modems and fax software stop working.",
    ));
    v.push(feature(
        "feature-disable-ie11",
        "Remove Internet Explorer 11",
        "Internet-Explorer-Optional-amd64",
        false,
        Risk::Medium,
        "Removes the legacy browser engine entry point. Many businesses still use it for old intranet sites.",
        "Some old applications embed the Internet Explorer engine and stop working. Microsoft Edge is not affected.",
    ));
    v.push(feature(
        "feature-disable-xps-viewer",
        "Remove the XPS Viewer",
        "XPS-Viewer",
        false,
        Risk::Low,
        "Removes the XPS document viewer, which most users never open.",
        "XPS files can still be opened with other viewers.",
    ));
    v.push(feature(
        "feature-disable-math-recogniser",
        "Remove the math recogniser",
        "MathRecognizer",
        false,
        Risk::Low,
        "Removes the handwriting math input component used by Math Input Panel.",
        "Handwritten equations are no longer converted in legacy tools.",
    ));
    v.push(feature(
        "feature-disable-ocr",
        "Remove the optional OCR language pack",
        "Language.OCR",
        false,
        Risk::Low,
        "Removes the OCR engine used by some scanning and accessibility tools.",
        "Windows Scan and Reading Progress may need it back.",
    ));
    v.push(feature(
        "feature-disable-wmp",
        "Remove Windows Media Player",
        "WindowsMediaPlayer",
        false,
        Risk::Medium,
        "Removes the legacy player and its shell integration.",
        "Media Foundation and modern media apps remain available.",
    ));
    v.push(feature(
        "feature-disable-msrdc",
        "Remove Remote Differential Compression",
        "MSRDC-Infrastructure",
        false,
        Risk::Low,
        "Removes a legacy compression API that few modern programs use.",
        "Some older backup and deployment tools depend on it.",
    ));
    v
}
