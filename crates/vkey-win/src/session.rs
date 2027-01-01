use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};

/// System power / session events that trigger vault auto-locking or background sync.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemEvent {
    SessionLock,
    SessionUnlock,
    Suspend,
    Resume,
}

static HIDDEN_HWND: AtomicIsize = AtomicIsize::new(0);
static SESSION_MONITOR_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Returns the hidden daemon window `HWND` (used as fallback parent for `IUserConsentVerifierInterop`).
pub fn daemon_hwnd() -> isize {
    HIDDEN_HWND.load(Ordering::SeqCst)
}

/// Returns `true` if the Win32 session lock / suspend monitor is active.
pub fn is_session_monitor_active() -> bool {
    SESSION_MONITOR_ACTIVE.load(Ordering::SeqCst)
}

/// Starts a background thread hosting a hidden Win32 window subscribed to
/// `WM_WTSSESSION_CHANGE` (`WTS_SESSION_LOCK`) and `WM_POWERBROADCAST` (`PBT_APMSUSPEND`).
pub fn spawn_session_monitor<F>(on_event: F)
where
    F: Fn(SystemEvent) + Send + Sync + 'static,
{
    #[cfg(windows)]
    {
        win_impl::spawn_monitor_win(on_event);
    }
    #[cfg(not(windows))]
    {
        let _ = on_event;
    }
}

#[cfg(windows)]
mod win_impl {
    use super::*;
    use std::sync::OnceLock;
    use tracing::{error, info};
    use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::System::RemoteDesktop::{
        NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification, WTSUnRegisterSessionNotification,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, MSG,
        PBT_APMRESUMEAUTOMATIC, PBT_APMSUSPEND, RegisterClassW, TranslateMessage,
        WM_POWERBROADCAST, WM_WTSSESSION_CHANGE, WNDCLASSW, WS_OVERLAPPEDWINDOW,
        WTS_SESSION_LOCK, WTS_SESSION_UNLOCK,
    };
    use windows::core::w;

    static CALLBACK: OnceLock<Box<dyn Fn(SystemEvent) + Send + Sync>> = OnceLock::new();

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_WTSSESSION_CHANGE if wparam.0 as u32 == WTS_SESSION_LOCK => {
                if let Some(cb) = CALLBACK.get() {
                    cb(SystemEvent::SessionLock);
                }
            }
            WM_WTSSESSION_CHANGE if wparam.0 as u32 == WTS_SESSION_UNLOCK => {
                if let Some(cb) = CALLBACK.get() {
                    cb(SystemEvent::SessionUnlock);
                }
            }
            WM_POWERBROADCAST if wparam.0 as u32 == PBT_APMSUSPEND => {
                if let Some(cb) = CALLBACK.get() {
                    cb(SystemEvent::Suspend);
                }
            }
            WM_POWERBROADCAST if wparam.0 as u32 == PBT_APMRESUMEAUTOMATIC => {
                if let Some(cb) = CALLBACK.get() {
                    cb(SystemEvent::Resume);
                }
            }
            _ => {}
        }
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    pub fn spawn_monitor_win<F>(on_event: F)
    where
        F: Fn(SystemEvent) + Send + Sync + 'static,
    {
        let _ = CALLBACK.set(Box::new(on_event));
        std::thread::Builder::new()
            .name("vkey-win-session".into())
            .spawn(|| unsafe {
                let class_name = w!("VkeyHiddenSessionWindow");
                let wc = WNDCLASSW {
                    lpfnWndProc: Some(wnd_proc),
                    lpszClassName: class_name,
                    ..Default::default()
                };
                RegisterClassW(&wc);

                let Ok(hwnd) = CreateWindowExW(
                    Default::default(),
                    class_name,
                    w!("vkey"),
                    WS_OVERLAPPEDWINDOW,
                    0,
                    0,
                    0,
                    0,
                    None,
                    None,
                    None,
                    None,
                ) else {
                    error!("failed to create hidden Win32 session monitor window");
                    return;
                };

                HIDDEN_HWND.store(hwnd.0 as isize, Ordering::SeqCst);

                if let Err(err) = WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) {
                    error!(%err, "WTSRegisterSessionNotification failed");
                    SESSION_MONITOR_ACTIVE.store(false, Ordering::SeqCst);
                } else {
                    SESSION_MONITOR_ACTIVE.store(true, Ordering::SeqCst);
                    info!("registered Win32 WTS session lock & suspend monitor");
                }

                let mut msg = MSG::default();
                loop {
                    let ret = GetMessageW(&mut msg, None, 0, 0).0;
                    if ret == 0 {
                        break;
                    }
                    if ret < 0 {
                        error!("GetMessageW returned -1 in session monitor loop");
                        break;
                    }
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }

                let _ = WTSUnRegisterSessionNotification(hwnd);
                SESSION_MONITOR_ACTIVE.store(false, Ordering::SeqCst);
                HIDDEN_HWND.store(0, Ordering::SeqCst);
            })
            .ok();
    }
}
