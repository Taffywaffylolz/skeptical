//! Live monitoring that never blocks the GUI.

use std::time::Instant;

use serde::{Deserialize, Serialize};
use sysinfo::{Disks, Networks, System};

use super::hardware::{self, LiveStats};

pub const HISTORY: usize = 60;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Sample {
    pub cpu: f32,
    pub ram: f32,
    pub gpu: f32,
    pub disk: f32,
    pub net_down: f64,
    pub net_up: f64,
    pub cpu_temp: Option<f32>,
    pub process_count: usize,
    pub thread_count: usize,
    pub uptime: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProcessRow {
    pub pid: u32,
    pub name: String,
    pub cpu: f32,
    pub memory: u64,
}

pub struct Monitor {
    sys: System,
    networks: Networks,
    disks: Disks,
    last: Option<Instant>,
    last_live: Option<LiveStats>,
    pub cpu_history: Vec<f32>,
    pub ram_history: Vec<f32>,
    pub gpu_history: Vec<f32>,
    pub disk_history: Vec<f32>,
    pub net_history: Vec<f32>,
    last_counters: Option<(u64, u64, u64, u64)>,
}

impl Monitor {
    pub fn new() -> Option<Self> {
        let mut sys = System::new_all().ok()?;
        sys.refresh_cpu_usage();
        Some(Self {
            sys,
            networks: Networks::new_with_refreshed_list().ok()?,
            disks: Disks::new_with_refreshed_list().ok()?,
            last: Some(Instant::now()),
            last_live: None,
            cpu_history: Vec::with_capacity(HISTORY),
            ram_history: Vec::with_capacity(HISTORY),
            gpu_history: Vec::with_capacity(HISTORY),
            disk_history: Vec::with_capacity(HISTORY),
            net_history: Vec::with_capacity(HISTORY),
            last_counters: None,
        })
    }

    /// Take a sample. `gpu` is supplied by an optional GPU counter query.
    pub fn tick(&mut self, gpu: Option<f32>) -> Sample {
        let elapsed = self
            .last
            .map(|t| t.elapsed().as_secs_f64().max(0.2))
            .unwrap_or(1.0);
        self.last = Some(Instant::now());
        let mut live = hardware::live(&mut self.sys, &mut self.networks, &mut self.disks, gpu);

        let (read_rate, write_rate, down_rate, up_rate) = if let Some(previous) = &self.last_live {
            (
                (live.disk_io_read.saturating_sub(previous.disk_io_read)) as f64 / elapsed,
                (live.disk_io_write.saturating_sub(previous.disk_io_write)) as f64 / elapsed,
                (live.net_down.saturating_sub(previous.net_down)) as f64 / elapsed,
                (live.net_up.saturating_sub(previous.net_up)) as f64 / elapsed,
            )
        } else {
            (0.0, 0.0, 0.0, 0.0)
        };
        live.disk_read_rate = read_rate;
        live.disk_write_rate = write_rate;
        live.net_down_rate = down_rate;
        live.net_up_rate = up_rate;
        self.last_live = Some(live.clone());

        let gpu_value = gpu.unwrap_or(0.0);
        let disk_rate = ((read_rate + write_rate) / 1024.0 / 1024.0) as f32;
        push(&mut self.cpu_history, live.cpu_usage);
        push(&mut self.ram_history, live.ram_percent);
        push(&mut self.gpu_history, gpu_value);
        push(&mut self.disk_history, disk_rate);
        push(&mut self.net_history, (down_rate / 1024.0 / 1024.0) as f32);

        Sample {
            cpu: live.cpu_usage,
            ram: live.ram_percent,
            gpu: gpu_value,
            disk: disk_rate,
            net_down: down_rate,
            net_up: up_rate,
            cpu_temp: live.cpu_temp,
            process_count: live.process_count,
            thread_count: live.thread_count,
            uptime: live.uptime_seconds,
        }
    }

    pub fn processes(&mut self) -> Vec<ProcessRow> {
        self.sys
            .refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        let mut rows: Vec<ProcessRow> = self
            .sys
            .processes()
            .iter()
            .filter(|(_, p)| p.cpu_usage() > 0.0 || p.memory() > 0)
            .map(|(pid, p)| ProcessRow {
                pid: pid.as_u32(),
                name: p.name().to_string_lossy().to_string(),
                cpu: p.cpu_usage(),
                memory: p.memory(),
            })
            .collect();
        rows.sort_by(|a, b| {
            b.cpu
                .partial_cmp(&a.cpu)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        rows.truncate(40);
        rows
    }
}

fn push(history: &mut Vec<f32>, value: f32) {
    if history.len() >= HISTORY {
        history.remove(0);
    }
    history.push(value.clamp(0.0, 100.0));
}

/// Build an SVG path for a smooth line chart in Slint's Path element.
pub fn chart_path(values: &[f32], width: f32, height: f32) -> String {
    if values.is_empty() {
        return String::new();
    }
    let n = values.len();
    let step = if n > 1 { width / (n - 1) as f32 } else { width };
    let mut path = String::with_capacity(n * 24);
    for (i, value) in values.iter().enumerate() {
        let x = i as f32 * step;
        let y = height - (value.clamp(0.0, 100.0) / 100.0) * (height - 4.0) - 2.0;
        if i == 0 {
            path.push_str(&format!("M {x:.1} {y:.1}"));
        } else {
            path.push_str(&format!(" L {x:.1} {y:.1}"));
        }
    }
    path
}

/// Same path closed to the baseline, used for the gradient area underneath.
pub fn chart_area_path(values: &[f32], width: f32, height: f32) -> String {
    let line = chart_path(values, width, height);
    if line.is_empty() {
        return line;
    }
    format!("{line} L {width:.1} {height:.1} L 0 {height:.1} Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_is_bounded() {
        let mut history = Vec::new();
        for i in 0..(HISTORY * 2) {
            push(&mut history, i as f32);
        }
        assert_eq!(history.len(), HISTORY);
    }

    #[test]
    fn charts_handle_empty_and_real_data() {
        assert!(chart_path(&[], 100.0, 50.0).is_empty());
        let path = chart_path(&[0.0, 50.0, 100.0], 100.0, 50.0);
        assert!(path.starts_with("M 0.0"));
        assert!(path.contains("L 50.0"));
        assert!(chart_area_path(&[10.0, 20.0], 100.0, 50.0).ends_with('Z'));
    }
}
