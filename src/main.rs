#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use tracing::{error, info, warn};
use vkey_win::startup::{
    UI_WINDOW_TITLE, UiInstanceOutcome, acquire_or_focus_ui_instance,
    acquire_ui_instance_after_update, cleanup_old_executable, try_acquire_single_instance,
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
    let reopen_ui = args.iter().any(|a| a == "--reopen-ui");

    // On-demand GPU UI process: enforce single-instance UI and exit when the window closes.
    // During `--after-update`, wait for the exiting previous UI to release its mutex rather than
    // focusing the dying old-version window.
    if is_ui {
        let ui_outcome = if is_after_update {
            acquire_ui_instance_after_update()
        } else {
            acquire_or_focus_ui_instance(UI_WINDOW_TITLE)
        };
        let _ui_guard = match ui_outcome {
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
                    is_after_update,
                    "vkey-ui mutex held across retries, but no verified window was found; exiting"
                );
                if is_after_update {
                    std::process::exit(2);
                }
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
    // During `--after-update` handoff, wait up to 10s for the exiting old daemon to release the
    // mutex; if it still hasn't exited, fail explicitly instead of silently spawning UI against
    // the old daemon. Otherwise, if `vkey-daemon` is already running and the user double-clicks
    // `vkey.exe`, spawn `--ui` and exit immediately.
    let _guard = match try_acquire_single_instance(is_after_update) {
        Ok(Some(g)) => g,
        Ok(None) if is_after_update => {
            error!(
                "timed out waiting for previous vkey-daemon to exit during --after-update handoff"
            );
            std::process::exit(1);
        }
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

    if let Err(err) = vkey_daemon::run(is_minimized, reopen_ui) {
        eprintln!("vkey-daemon exited with error: {err}");
        std::process::exit(1);
    }
}
