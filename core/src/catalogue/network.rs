//! Network stack preferences with documented Windows policies only.
//! No unsupported TCP hacks or invented latency claims.

use crate::catalogue::entry::registry;
use crate::model::{Category, Hive, RegValue, Risk, Tweak};

const MULTIMEDIA: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile";

pub fn tweaks() -> Vec<Tweak> {
    let mut v = Vec::new();
    v.push(registry(
        "network-disable-throttling",
        "Turn off the multimedia network throttle",
        Category::Network,
        Risk::Medium,
        Hive::LocalMachine,
        MULTIMEDIA,
        "NetworkThrottlingIndex",
        RegValue::Dword(0xFFFF_FFFF),
        "Removes a scheduler limit that reserves network capacity for multimedia streams. It can reduce stutter in games with voice chat. It also reduces the reservation available to audio and video calls.",
    ));
    v.push(registry(
        "network-qos-reserved-bandwidth",
        "Release the QoS reserved bandwidth",
        Category::Network,
        Risk::Low,
        Hive::LocalMachine,
        r"SOFTWARE\Policies\Microsoft\Windows\Psched",
        "NonBestEffortLimit",
        RegValue::Dword(0),
        "Windows no longer keeps 20% of link capacity reserved for QoS traffic that rarely asks for it. Real QoS reservations are still honoured while in use.",
    ));
    v.push(registry(
        "network-disable-llmnr",
        "Turn off LLMNR name resolution",
        Category::Network,
        Risk::Medium,
        Hive::LocalMachine,
        r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
        "EnableMulticast",
        RegValue::Dword(0),
        "Stops multicast name lookups, which reduces spoofing and broadcast noise. Local names must resolve through DNS or mDNS instead.",
    ));
    v
}
