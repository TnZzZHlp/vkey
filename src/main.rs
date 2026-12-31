#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use tracing::{error, info, warn};
use vkey_win::startup::{
    UI_WINDOW_TITLE, UiInstanceOutcome, acquire_or_focus_ui_instance,
    acquire_ui_instance_after_update, cleanup_old_executable_with_state_path,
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
    let reopen_ui = args.iter().any(|a| a == "--reopen-ui");
    let shutdown_target = args
        .iter()
        .find_map(|a| a.strip_prefix("--shutdown-target="))
        .map(std::path::PathBuf::from);
    let is_shutdown = shutdown_target.is_some() || args.iter().any(|a| a == "--shutdown");

    // Graceful IPC shutdown helper (used by installer upgrades before replacing `vkey.exe`).
    // When `--shutdown-target=<path>` is provided, verifies that the control pipe server belongs
    // to that exact installation before sending `RpcRequest::Shutdown`.
    if is_shutdown {
        match vkey_daemon::request_graceful_shutdown(shutdown_target.as_deref()) {
            Ok(()) => {
                info!("graceful shutdown request acknowledged by vkey-daemon");
                return;
            }
            Err(err) => {
                warn!(%err, "graceful shutdown request did not complete");
                std::process::exit(1);
            }
        }
    }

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
                if is_after_update {
                    std::process::exit(3);
                }
                return;
            }
        };
        vkey_ui::run();
        return;
    }

    // Single-instance per-user mutex guard:
    // During `--after-update` handoff, wait up to 10s for the exiting old daemon to release the
    // mutex; if it still hasn't exited, fail explicitly instead of silently spawning UI against
    // the old daemon. Otherwise, if `vkey-daemon` is already running:
    // - `--background`/`--minimized` (without `--reopen-ui`) exits silently so background launches
    //   never unexpectedly pop up the GUI;
    // - interactive launches (or explicit `--reopen-ui`) spawn/focus `--ui` and exit immediately.
    let _guard = match try_acquire_single_instance(is_after_update) {
        Ok(Some(g)) => g,
        Ok(None) if is_after_update => {
            error!(
                "timed out waiting for previous vkey-daemon to exit during --after-update handoff"
            );
            std::process::exit(1);
        }
        Ok(None) => {
            if is_minimized && !reopen_ui {
                info!("vkey-daemon already running; exiting silently (--minimized)");
                return;
            }
            info!("vkey-daemon already running; launching --ui and exiting");
            vkey_daemon::spawn_ui_process();
            return;
        }
        Err(err) => {
            eprintln!("failed to acquire single-instance mutex: {err}");
            std::process::exit(1);
        }
    };

    // Clean up leftover `vkey.exe.old` at startup ONLY on normal launches.
    // During `--after-update`, `vkey-daemon` defers backup cleanup until after UI handoff so
    // previous-version UI window detection can still match `vkey.exe.old`.
    if !is_after_update
        && let Ok(exe) = std::env::current_exe()
    {
        cleanup_old_executable_with_state_path(&exe, Some(&vkey_core::VkeyConfig::update_state_path()));
    }

    if let Err(err) = vkey_daemon::run(is_minimized, is_after_update, reopen_ui) {
        eprintln!("vkey-daemon exited with error: {err}");
        std::process::exit(1);
    }
}
