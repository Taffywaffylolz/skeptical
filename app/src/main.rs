// Suppress the extra console window on Windows release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod ui_generated {
    slint::include_modules!();
    // The generated module is private by default; re-export every generated
    // type (globals, model structs and the window) for the whole crate.
    pub use slint_generatedAppWindow::*;
}

pub use ui_generated::*;

mod auth;
mod config;
mod controller;
mod pages;
mod window;

use anyhow::Result;

fn init_logging() -> tracing_appender::non_blocking::WorkerGuard {
    let directory = skeptical_core::util::logs_dir()
        .unwrap_or_else(|_| std::env::temp_dir().join("skeptical-logs"));
    let appender = tracing_appender::rolling::daily(directory, "skeptical.log");
    let (writer, guard) = tracing_appender::non_blocking(appender);
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(writer)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "skeptical=info,skeptical_core=info,warn".into()),
        )
        .init();
    guard
}

fn main() -> Result<()> {
    window::enable_dpi_awareness();
    let _log_guard = init_logging();
    tracing::info!("Skeptical {} starting", env!("CARGO_PKG_VERSION"));

    let controller = controller::Controller::new()?;
    let ui = AppWindow::new()?;
    controller.attach(&ui);
    // Centre after the event loop starts: the window backend has applied the
    // monitor DPI scale by then, so the final physical size is known.
    let centre_timer = slint::Timer::default();
    {
        let weak = ui.as_weak();
        centre_timer.start(
            slint::TimerMode::SingleShot,
            std::time::Duration::from_millis(300),
            move || {
                if let Some(ui) = weak.upgrade() {
                    window::center_main_window();
                    ui.window().set_minimized(false);
                }
            },
        );
    }
    ui.run()?;
    centre_timer.stop();
    Ok(())
}
