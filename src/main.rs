#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use tracing::{error, info, warn};
use vkey_win::startup::{
    UI_WINDOW_TITLE, UiInstanceOutcome, acquire_or_focus_ui_instance, cleanup_old_executable,
    try_acquire_single_instance,
};

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args: Vec<String> = std::env::args().skip(1).collect();
    let is_ui = args.iter().any(|a| a == "--ui");
    let is_minimized = args.iter().any(|a| a == "--minimized" || a == "--background");
    let is_after_update = args.iter().any(|a| a == "--after-update");

    // On-demand GPU UI process: enforce single-instance UI and exit when the window closes.
    if is_ui {
        let _ui_guard = match acquire_or_focus_ui_instance(UI_WINDOW_TITLE) {
            Ok(UiInstanceOutcome::Acquired(g)) => g,
            Ok(UiInstanceOutcome::FocusedExisting) => {
                info!("vkey-ui already running; focused existing window and exiting");
                return;
            }
            Ok(UiInstanceOutcome::SignaledExisting) => {
                info!(
                    "vkey-ui already running; signaled existing window (foreground locked) and exiting"
                );
                return;
            }
            Ok(UiInstanceOutcome::TimedOutWithoutWindow) => {
                warn!(
                    "vkey-ui mutex held across retries, but no verified window was found; exiting"
                );
                return;
            }
            Err(err) => {
                error!(%err, "failed to acquire UI single-instance mutex");
                return;
            }
        };
        vkey_ui::run();
        return;
    }

    // Single-instance per-user mutex guard:
    // During `--after-update` handoff, retry briefly while the exiting old daemon releases the mutex.
    // Otherwise, if `vkey-daemon` is already running and the user double-clicks `vkey.exe`,
    // spawn `--ui` and exit immediately.
    let _guard = match try_acquire_single_instance(is_after_update) {
        Ok(Some(g)) => g,
        Ok(None) => {
            info!("vkey-daemon already running; launching --ui and exiting");
            vkey_daemon::spawn_ui_process();
            return;
        }
        Err(err) => {
            eprintln!("failed to acquire single-instance mutex: {err}");
            std::process::exit(1);
        }
    };

    // Clean up leftover `vkey.exe.old` only AFTER acquiring single-instance ownership.
    if let Ok(exe) = std::env::current_exe() {
        cleanup_old_executable(&exe);
    }

    if let Err(err) = vkey_daemon::run(is_minimized) {
        eprintln!("vkey-daemon exited with error: {err}");
        std::process::exit(1);
    }
}
