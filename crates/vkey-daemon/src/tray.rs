use tokio::sync::mpsc;

/// Commands emitted from the system tray icon menu into the `vkey-daemon` event loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayCommand {
    OpenUi,
    LockNow,
    SyncVault,
    CheckUpdate,
    Quit,
}

/// Spawns the lightweight system tray host (no GPU / wgpu).
/// On Windows, uses `tray-icon` with a native Win32 message pump; on non-Windows hosts this is a no-op.
pub fn spawn_tray(tx: mpsc::UnboundedSender<TrayCommand>) {
    #[cfg(windows)]
    {
        win_impl::spawn_tray_win(tx);
    }
    #[cfg(not(windows))]
    {
        let _ = tx;
    }
}

#[cfg(windows)]
mod win_impl {
    use super::*;
    use tracing::{error, info};
    use tray_icon::menu::{Menu, MenuEvent, MenuItem};
    use tray_icon::{Icon, TrayIconBuilder, TrayIconEvent};
    use windows::Win32::UI::WindowsAndMessaging::{
        DispatchMessageW, MSG, PM_REMOVE, PeekMessageW, TranslateMessage, WM_QUIT,
    };

    pub fn spawn_tray_win(tx: mpsc::UnboundedSender<TrayCommand>) {
        std::thread::Builder::new()
            .name("vkey-tray".into())
            .spawn(move || {
                let menu = Menu::new();
                let item_open = MenuItem::new("打开 vkey", true, None);
                let item_sync = MenuItem::new("立即同步 SSH 密钥", true, None);
                let item_lock = MenuItem::new("立即锁定", true, None);
                let item_update = MenuItem::new("检查更新", true, None);
                let item_quit = MenuItem::new("退出 vkey", true, None);

                let _ = menu.append(&item_open);
                let _ = menu.append(&item_sync);
                let _ = menu.append(&item_lock);
                let _ = menu.append(&item_update);
                let _ = menu.append(&item_quit);

                // Minimal 16x16 RGBA solid emerald-teal shield icon embedded in-memory (1 KB).
                let mut rgba = Vec::with_capacity(16 * 16 * 4);
                for y in 0..16u8 {
                    for x in 0..16u8 {
                        let border = x == 0 || y == 0 || x == 15 || y == 15;
                        if border {
                            rgba.extend_from_slice(&[20, 184, 166, 255]);
                        } else {
                            rgba.extend_from_slice(&[15, 23, 42, 255]);
                        }
                    }
                }
                let icon = match Icon::from_rgba(rgba, 16, 16) {
                    Ok(i) => i,
                    Err(err) => {
                        error!(%err, "failed to create tray icon");
                        return;
                    }
                };

                let _tray = match TrayIconBuilder::new()
                    .with_menu(Box::new(menu))
                    .with_tooltip("vkey — Bitwarden SSH Agent")
                    .with_icon(icon)
                    .build()
                {
                    Ok(t) => t,
                    Err(err) => {
                        error!(%err, "failed to build Windows tray icon");
                        return;
                    }
                };
                info!("Windows system tray initialized with Win32 message pump");

                let open_id = item_open.id().clone();
                let sync_id = item_sync.id().clone();
                let lock_id = item_lock.id().clone();
                let update_id = item_update.id().clone();
                let quit_id = item_quit.id().clone();

                // Pump Win32 window messages so tray icon & context menu events are dispatched.
                let mut msg = MSG::default();
                loop {
                    unsafe {
                        while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
                            if msg.message == WM_QUIT {
                                return;
                            }
                            let _ = TranslateMessage(&msg);
                            DispatchMessageW(&msg);
                        }
                    }

                    while let Ok(ev) = MenuEvent::receiver().try_recv() {
                        let cmd = if ev.id == open_id {
                            Some(TrayCommand::OpenUi)
                        } else if ev.id == sync_id {
                            Some(TrayCommand::SyncVault)
                        } else if ev.id == lock_id {
                            Some(TrayCommand::LockNow)
                        } else if ev.id == update_id {
                            Some(TrayCommand::CheckUpdate)
                        } else if ev.id == quit_id {
                            Some(TrayCommand::Quit)
                        } else {
                            None
                        };
                        if let Some(c) = cmd {
                            let is_quit = c == TrayCommand::Quit;
                            let _ = tx.send(c);
                            if is_quit {
                                return;
                            }
                        }
                    }

                    while let Ok(ev) = TrayIconEvent::receiver().try_recv() {
                        if matches!(
                            ev,
                            TrayIconEvent::Click {
                                button: tray_icon::MouseButton::Left,
                                button_state: tray_icon::MouseButtonState::Up,
                                ..
                            } | TrayIconEvent::DoubleClick { .. }
                        ) {
                            let _ = tx.send(TrayCommand::OpenUi);
                        }
                    }

                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
            })
            .ok();
    }
}
