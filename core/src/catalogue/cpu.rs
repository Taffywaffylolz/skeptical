//! CPU settings through supported power management and the Windows scheduler.

use crate::catalogue::entry::power;
use crate::model::{Category, Risk, Tweak};

const PROCESSOR: &str = "54533251-82be-4824-96c1-47b60b740d00";

pub fn tweaks() -> Vec<Tweak> {
    let mut v = Vec::new();
    v.push(power(
        "cpu-minimum-state-5",
        "Let the CPU reach its lowest power state",
        Category::Cpu,
        PROCESSOR,
        "893dee8e-2bef-41e0-89c6-b55d0929964c",
        5,
        5,
        Risk::Low,
        "A minimum processor state of 5% lets the CPU clock down when idle, which cuts heat, fan noise and battery drain.",
    ));
    v.push(power(
        "cpu-maximum-state-100",
        "Allow 100% maximum processor state",
        Category::Cpu,
        PROCESSOR,
        "bc5038f7-23e0-4960-96da-33abaf5935ec",
        100,
        100,
        Risk::Low,
        "The CPU may use its full frequency range instead of being capped below its rated speed.",
    ));
    v.push(power(
        "cpu-boost-aggressive",
        "Set processor performance boost to Aggressive",
        Category::Cpu,
        PROCESSOR,
        "be337238-0d82-4146-a960-4f3749d470c7",
        2,
        1,
        Risk::Medium,
        "Cores boost sooner and stay boosted longer. This improves short bursts of work and raises power use and heat.",
    ));
    v.push(power(
        "cpu-boost-policy-100",
        "Allow full processor performance boost",
        Category::Cpu,
        PROCESSOR,
        "45bcc044-d885-43e2-8605-ee0ec6e96b59",
        100,
        100,
        Risk::Medium,
        "Removes the boost ceiling so the processor can reach its maximum boost ratio on demand.",
    ));
    v.push(power(
        "cpu-core-parking-off",
        "Disable core parking",
        Category::Cpu,
        PROCESSOR,
        "0cc5b647-c1df-4637-891a-dec35c318583",
        100,
        100,
        Risk::Medium,
        "Every CPU core stays available for scheduling instead of being parked when idle. This can reduce latency spikes but raises idle power.",
    ));
    v.push(power(
        "cpu-active-cooling",
        "Prefer active cooling",
        Category::Cpu,
        PROCESSOR,
        "94d3a615-a899-4ac5-ae2b-e4d8f634367f",
        0,
        0,
        Risk::Low,
        "The system increases fan speed before reducing processor performance when it gets hot.",
    ));
    v.push(power(
        "cpu-latency-hint-100",
        "Ask Windows for low-latency processor scheduling",
        Category::Cpu,
        PROCESSOR,
        "619b6500-aa59-4d46-b7ca-1b0b0cbd0e2e",
        100,
        100,
        Risk::Medium,
        "Sets the processor latency sensitivity hint to its maximum. Windows favours responsiveness over power saving. Some systems ignore this hint.",
    ));
    v
}
