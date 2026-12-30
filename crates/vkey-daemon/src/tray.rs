use tokio::sync::mpsc;

pub const MENU_OPEN_LABEL: &str = "打开 vkey";
pub const MENU_SYNC_LABEL: &str = "立即同步";
pub const MENU_LOCK_LABEL: &str = "立即锁定";
pub const MENU_UPDATE_LABEL: &str = "检查更新";
pub const MENU_QUIT_LABEL: &str = "退出 vkey";

/// Commands emitted from the system tray icon menu into the `vkey-daemon` event loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayCommand {
    OpenUi,
    LockNow,
    SyncVault,
    CheckUpdate,
    Quit,
}

/// Platform-independent tray pointer events fed into [`TrayClickTracker`].
#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TrayMouseEvent {
    LeftDown,
    LeftUp,
    RightDown,
    RightUp,
    MiddleDown,
    MiddleUp,
    DoubleClick,
    Leave,
    Other,
}

/// Tracks tray icon pointer state so only a genuine left-click (`LeftDown` followed by `LeftUp`
/// on the tray icon without leaving the icon or intervening right/middle/double-click events)
/// emits [`TrayCommand::OpenUi`].
#[cfg(any(windows, test))]
#[derive(Debug, Default)]
pub(crate) struct TrayClickTracker {
    left_down: bool,
}

#[cfg(any(windows, test))]
impl TrayClickTracker {
    pub(crate) fn reset(&mut self) {
        self.left_down = false;
    }

    pub(crate) fn handle(&mut self, event: TrayMouseEvent) -> Option<TrayCommand> {
        match event {
            TrayMouseEvent::LeftDown => {
                self.left_down = true;
                None
            }
            TrayMouseEvent::LeftUp => {
                if std::mem::take(&mut self.left_down) {
                    Some(TrayCommand::OpenUi)
                } else {
                    None
                }
            }
            TrayMouseEvent::RightDown
            | TrayMouseEvent::RightUp
            | TrayMouseEvent::MiddleDown
            | TrayMouseEvent::MiddleUp
            | TrayMouseEvent::DoubleClick
            | TrayMouseEvent::Leave => {
                self.left_down = false;
                None
            }
            TrayMouseEvent::Other => None,
        }
    }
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
    use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
    use windows::Win32::UI::WindowsAndMessaging::{
        DispatchMessageW, MSG, PM_REMOVE, PeekMessageW, TranslateMessage, WM_QUIT,
    };

    fn map_tray_event(ev: &TrayIconEvent) -> TrayMouseEvent {
        match ev {
            TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Down,
                ..
            } => TrayMouseEvent::LeftDown,
            TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } => TrayMouseEvent::LeftUp,
            TrayIconEvent::Click {
                button: MouseButton::Right,
                button_state: MouseButtonState::Down,
                ..
            } => TrayMouseEvent::RightDown,
            TrayIconEvent::Click {
                button: MouseButton::Right,
                button_state: MouseButtonState::Up,
                ..
            } => TrayMouseEvent::RightUp,
            TrayIconEvent::Click {
                button: MouseButton::Middle,
                button_state: MouseButtonState::Down,
                ..
            } => TrayMouseEvent::MiddleDown,
            TrayIconEvent::Click {
                button: MouseButton::Middle,
                button_state: MouseButtonState::Up,
                ..
            } => TrayMouseEvent::MiddleUp,
            TrayIconEvent::DoubleClick { .. } => TrayMouseEvent::DoubleClick,
            TrayIconEvent::Leave { .. } => TrayMouseEvent::Leave,
            _ => TrayMouseEvent::Other,
        }
    }

    pub fn spawn_tray_win(tx: mpsc::UnboundedSender<TrayCommand>) {
        std::thread::Builder::new()
            .name("vkey-tray".into())
            .spawn(move || {
                let menu = Menu::new();
                let item_open = MenuItem::new(MENU_OPEN_LABEL, true, None);
                let item_sync = MenuItem::new(MENU_SYNC_LABEL, true, None);
                let item_lock = MenuItem::new(MENU_LOCK_LABEL, true, None);
                let item_update = MenuItem::new(MENU_UPDATE_LABEL, true, None);
                let item_quit = MenuItem::new(MENU_QUIT_LABEL, true, None);

                let _ = menu.append(&item_open);
                let _ = menu.append(&item_sync);
                let _ = menu.append(&item_lock);
                let _ = menu.append(&item_update);
                let _ = menu.append(&item_quit);

                // Embedded 32x32 transparent RGBA VKey brand icon (4 KB).
                const TRAY_ICON_RGBA_32: &[u8] =
                    include_bytes!("../../../assets/vkey-tray-32.rgba");
                let icon = match Icon::from_rgba(TRAY_ICON_RGBA_32.to_vec(), 32, 32) {
                    Ok(i) => i,
                    Err(err) => {
                        error!(%err, "failed to create tray icon");
                        return;
                    }
                };

                let _tray = match TrayIconBuilder::new()
                    .with_menu(Box::new(menu))
                    .with_menu_on_left_click(false)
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

                let mut click_tracker = TrayClickTracker::default();

                // Pump Win32 window messages so tray icon & context menu events are dispatched.
                let mut msg = MSG::default();
                loop {
                    #[allow(unsafe_code)]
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
                        click_tracker.reset();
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
                        if let Some(cmd) = click_tracker.handle(map_tray_event(&ev)) {
                            let _ = tx.send(cmd);
                        }
                    }

                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
            })
            .ok();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_menu_label_is_concise() {
        assert_eq!(MENU_SYNC_LABEL, "立即同步");
    }

    #[test]
    fn left_click_opens_ui_once() {
        let mut tracker = TrayClickTracker::default();
        assert_eq!(tracker.handle(TrayMouseEvent::Other), None);
        assert_eq!(tracker.handle(TrayMouseEvent::LeftDown), None);
        assert_eq!(
            tracker.handle(TrayMouseEvent::LeftUp),
            Some(TrayCommand::OpenUi)
        );
        // Repeated stray LeftUp without a new LeftDown does not re-trigger.
        assert_eq!(tracker.handle(TrayMouseEvent::LeftUp), None);
    }

    #[test]
    fn windows_left_double_click_sequence_only_opens_ui_once() {
        // Standard Win32 double-click sequence: LBUTTONDOWN -> LBUTTONUP -> LBUTTONDBLCLK -> LBUTTONUP
        let mut tracker = TrayClickTracker::default();
        assert_eq!(tracker.handle(TrayMouseEvent::LeftDown), None);
        assert_eq!(
            tracker.handle(TrayMouseEvent::LeftUp),
            Some(TrayCommand::OpenUi)
        );
        assert_eq!(tracker.handle(TrayMouseEvent::DoubleClick), None);
        assert_eq!(tracker.handle(TrayMouseEvent::LeftUp), None);
    }

    #[test]
    fn stray_left_up_after_context_menu_dismissal_does_not_open_ui() {
        let mut tracker = TrayClickTracker::default();
        assert_eq!(tracker.handle(TrayMouseEvent::RightDown), None);
        assert_eq!(tracker.handle(TrayMouseEvent::RightUp), None);
        // Dismissing popup menu may deliver an unpaired LeftUp over the tray icon.
        assert_eq!(tracker.handle(TrayMouseEvent::LeftUp), None);
    }

    #[test]
    fn leaving_icon_or_right_click_cancels_pending_left_down() {
        let mut tracker = TrayClickTracker::default();
        assert_eq!(tracker.handle(TrayMouseEvent::LeftDown), None);
        assert_eq!(tracker.handle(TrayMouseEvent::Leave), None);
        assert_eq!(tracker.handle(TrayMouseEvent::LeftUp), None);

        assert_eq!(tracker.handle(TrayMouseEvent::LeftDown), None);
        assert_eq!(tracker.handle(TrayMouseEvent::RightDown), None);
        assert_eq!(tracker.handle(TrayMouseEvent::LeftUp), None);

        // Menu event triggers reset(), clearing any pending LeftDown.
        assert_eq!(tracker.handle(TrayMouseEvent::LeftDown), None);
        tracker.reset();
        assert_eq!(tracker.handle(TrayMouseEvent::LeftUp), None);
    }

    #[test]
    fn right_and_middle_clicks_and_double_clicks_never_open_ui() {
        let mut tracker = TrayClickTracker::default();
        for ev in [
            TrayMouseEvent::RightDown,
            TrayMouseEvent::RightUp,
            TrayMouseEvent::MiddleDown,
            TrayMouseEvent::MiddleUp,
            TrayMouseEvent::DoubleClick,
            TrayMouseEvent::Other,
        ] {
            assert_eq!(tracker.handle(ev), None);
        }
    }
}
