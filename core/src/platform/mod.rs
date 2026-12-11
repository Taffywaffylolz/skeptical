//! Windows platform integration. Every function here talks to a real Windows
//! facility: the registry, the service control manager, Task Scheduler, power
//! management, DISM, or a documented Win32 API.

pub mod inventory;
pub mod registry;
pub mod win;

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::Result;

/// Short-lived caches for inventory that is expensive to query. A scan touches
/// thousands of entries, so each subsystem is queried once per generation.
pub struct Cached<T> {
    value: Mutex<Option<(Instant, T)>>,
    ttl: Duration,
}

impl<T: Clone> Cached<T> {
    pub const fn new(ttl: Duration) -> Self {
        Self {
            value: Mutex::new(None),
            ttl,
        }
    }

    pub fn get_or_try_init<F, E>(&self, init: F) -> Result<T, E>
    where
        F: FnOnce() -> Result<T, E>,
    {
        let mut guard = self.value.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((at, value)) = guard.as_ref() {
            if at.elapsed() < self.ttl {
                return Ok(value.clone());
            }
        }
        let value = init()?;
        *guard = Some((Instant::now(), value.clone()));
        Ok(value)
    }

    pub fn invalidate(&self) {
        if let Ok(mut guard) = self.value.lock() {
            *guard = None;
        }
    }
}

pub static SERVICE_STARTS: Cached<HashMap<String, u32>> = Cached::new(Duration::from_secs(20));
pub static TASK_STATES: Cached<HashMap<String, bool>> = Cached::new(Duration::from_secs(20));
pub static POWER_STATE: Cached<HashMap<(String, String), (u32, u32)>> =
    Cached::new(Duration::from_secs(20));
pub static FEATURE_STATES: Cached<HashMap<String, bool>> = Cached::new(Duration::from_secs(60));

/// Escape a registry path for display.
pub fn registry_escape(path: &str) -> String {
    path.to_string()
}

/// The running Windows build number (for example 22631). 0 when unknown.
pub fn windows_build() -> u32 {
    static BUILD: OnceLock<u32> = OnceLock::new();
    *BUILD.get_or_init(|| {
        registry::read_string(
            registry::Hive::LocalMachine,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "CurrentBuildNumber",
        )
        .ok()
        .flatten()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
    })
}
