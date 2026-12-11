//! Power plan settings shared by the CPU optimisation page and the library.

use crate::catalogue::entry::power;
use crate::model::{Category, Risk, Tweak};

const SLEEP: &str = "238C9FA8-0AAD-41ED-83F4-97BE242C8F20";
const VIDEO: &str = "7516B95F-F776-4464-8C53-06167F40CC99";
const PCIE: &str = "501A4D13-42AF-4429-9FD1-A8218C268E20";
const USB: &str = "2A737441-1930-4402-8D77-B2BEBBA308A3";

pub fn tweaks() -> Vec<Tweak> {
    let mut v = Vec::new();
    v.push(power(
        "power-sleep-30",
        "Sleep after 30 minutes",
        Category::Power,
        SLEEP,
        "29F6C1DB-86DA-48C5-9FDB-F2B67B1F44DA",
        1800,
        900,
        Risk::Low,
        "The PC sleeps after half an hour on wall power and fifteen minutes on battery, saving energy when you step away.",
    ));
    v.push(power(
        "power-hibernate-60",
        "Hibernate after 60 minutes",
        Category::Power,
        SLEEP,
        "9D7815A6-7EE4-497E-8888-515A05F02364",
        3600,
        1800,
        Risk::Medium,
        "Uses the hibernation file after the PC has slept for an hour. Hibernation must be enabled in Windows for this to have any effect.",
    ));
    v.push(power(
        "power-hybrid-sleep-off",
        "Turn off hybrid sleep",
        Category::Power,
        SLEEP,
        "94AC6D29-73CE-41A6-809F-6363BA21B47E",
        0,
        0,
        Risk::Medium,
        "Sleep writes less to disk because Windows does not also hibernate. A power loss during sleep will lose the open session.",
    ));
    v.push(power(
        "power-wake-timers-off",
        "Do not allow wake timers",
        Category::Power,
        SLEEP,
        "BD3B718A-0680-4D9D-8AB2-E1D2B4AC806D",
        0,
        0,
        Risk::Low,
        "Scheduled tasks can no longer wake the PC from sleep. Automatic maintenance will run at the next normal wake instead.",
    ));
    v.push(power(
        "power-display-off-10",
        "Turn off the display after 10 minutes",
        Category::Power,
        VIDEO,
        "3C0BC021-C8A8-4E07-A973-6B14CBCB2B7E",
        600,
        300,
        Risk::Low,
        "The display sleeps after ten minutes on wall power and five on battery, which is the largest energy saving on a laptop.",
    ));
    v.push(power(
        "power-adaptive-brightness-off",
        "Turn off adaptive brightness",
        Category::Power,
        VIDEO,
        "ADED5E82-B909-4619-9949-F5D71DAC0BCB",
        0,
        0,
        Risk::Low,
        "The screen keeps the brightness you choose instead of dimming according to the ambient light sensor.",
    ));
    v.push(power(
        "power-pcie-aspm-off",
        "Turn off PCI Express link power management",
        Category::Power,
        PCIE,
        "EE12F906-D277-404B-B6DA-E5FA1A576DF5",
        0,
        0,
        Risk::Medium,
        "PCIe devices stay in their active link state, which can reduce device latency. Power use and heat increase, especially on laptops.",
    ));
    v.push(power(
        "power-usb-selective-suspend-off",
        "Turn off USB selective suspend",
        Category::Power,
        USB,
        "48E6B7A6-50F5-4782-A5D4-53BB8F07E226",
        0,
        0,
        Risk::Medium,
        "USB devices stay powered during idle. This helps devices that disconnect or stutter after sleep, but uses more battery.",
    ));
    v
}
