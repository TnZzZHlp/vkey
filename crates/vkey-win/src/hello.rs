use crate::WinError;
use zeroize::Zeroizing;

/// Application-specific DPAPI entropy (not secret on its own, binds ciphertext to vkey).
#[cfg(windows)]
const DPAPI_ENTROPY: &[u8] = b"vkey-v1-dpapi-user-key";

/// Returns the current foreground window `HWND` on Windows (used by `vkey-ui` so
/// `IUserConsentVerifierInterop` anchors the Windows Hello dialog to the visible UI window).
pub fn foreground_hwnd() -> isize {
    #[cfg(windows)]
    {
        unsafe {
            windows::Win32::UI::WindowsAndMessaging::GetForegroundWindow().0 as isize
        }
    }
    #[cfg(not(windows))]
    {
        0
    }
}

/// Checks if Windows Hello (`UserConsentVerifier`) is available for the current user.
pub fn is_windows_hello_available() -> bool {
    #[cfg(windows)]
    {
        win_impl::is_hello_available_win()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Prompts Windows Hello verification anchored to a valid `HWND` via `IUserConsentVerifierInterop`
/// so the consent dialog is never pushed behind other windows.
pub fn request_windows_hello(hwnd: isize, message: &str) -> Result<bool, WinError> {
    #[cfg(windows)]
    {
        win_impl::request_hello_win(hwnd, message)
    }
    #[cfg(not(windows))]
    {
        let _ = (hwnd, message);
        Err(WinError::HelloUnavailable)
    }
}

/// Encrypts raw key material using Windows DPAPI (`CryptProtectData`, current user scope).
pub fn dpapi_protect(plaintext: &[u8]) -> Result<Vec<u8>, WinError> {
    #[cfg(windows)]
    {
        win_impl::dpapi_protect_win(plaintext)
    }
    #[cfg(not(windows))]
    {
        let _ = plaintext;
        Err(WinError::Api("DPAPI is only available on Windows".into()))
    }
}

/// Decrypts a DPAPI blob (`CryptUnprotectData`) into a `Zeroizing<Vec<u8>>`.
pub fn dpapi_unprotect(ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, WinError> {
    #[cfg(windows)]
    {
        win_impl::dpapi_unprotect_win(ciphertext)
    }
    #[cfg(not(windows))]
    {
        let _ = ciphertext;
        Err(WinError::Api("DPAPI is only available on Windows".into()))
    }
}

#[cfg(windows)]
mod win_impl {
    use super::*;
    use std::ffi::c_void;
    use windows::Foundation::IAsyncOperation;
    use windows::Security::Credentials::UI::{
        UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
    };
    use windows::Win32::Foundation::{HLOCAL, HWND, LocalFree};
    use windows::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    };
    use windows::Win32::System::WinRT::{
        IUserConsentVerifierInterop, RO_INIT_MULTITHREADED, RoInitialize,
    };
    use windows::core::{HSTRING, factory};

    fn ensure_winrt_init() {
        unsafe {
            let _ = RoInitialize(RO_INIT_MULTITHREADED);
        }
    }

    pub fn is_hello_available_win() -> bool {
        ensure_winrt_init();
        let Ok(op) = UserConsentVerifier::CheckAvailabilityAsync() else {
            return false;
        };
        matches!(op.get(), Ok(UserConsentVerifierAvailability::Available))
    }

    pub fn request_hello_win(hwnd: isize, message: &str) -> Result<bool, WinError> {
        ensure_winrt_init();
        let msg = HSTRING::from(message);
        let op: IAsyncOperation<UserConsentVerificationResult> = if hwnd != 0 {
            let interop: IUserConsentVerifierInterop =
                factory::<UserConsentVerifier, IUserConsentVerifierInterop>()
                    .map_err(|e| WinError::Api(format!("IUserConsentVerifierInterop: {e}")))?;
            unsafe {
                interop
                    .RequestVerificationForWindowAsync(HWND(hwnd as *mut c_void), &msg)
                    .map_err(|e| WinError::Api(format!("RequestVerificationForWindowAsync: {e}")))?
            }
        } else {
            UserConsentVerifier::RequestVerificationAsync(&msg)
                .map_err(|e| WinError::Api(format!("RequestVerificationAsync: {e}")))?
        };

        let result = op
            .get()
            .map_err(|e| WinError::Api(format!("Windows Hello await: {e}")))?;
        Ok(result == UserConsentVerificationResult::Verified)
    }

    pub fn dpapi_protect_win(plaintext: &[u8]) -> Result<Vec<u8>, WinError> {
        unsafe {
            let in_blob = CRYPT_INTEGER_BLOB {
                cbData: plaintext.len() as u32,
                pbData: plaintext.as_ptr() as *mut u8,
            };
            let entropy_blob = CRYPT_INTEGER_BLOB {
                cbData: DPAPI_ENTROPY.len() as u32,
                pbData: DPAPI_ENTROPY.as_ptr() as *mut u8,
            };
            let mut out_blob = CRYPT_INTEGER_BLOB::default();

            CryptProtectData(
                &in_blob,
                None,
                Some(&entropy_blob),
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
            .map_err(|e| WinError::Api(format!("CryptProtectData: {e}")))?;

            let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
            let out = slice.to_vec();
            let _ = LocalFree(HLOCAL(out_blob.pbData as *mut c_void));
            Ok(out)
        }
    }

    pub fn dpapi_unprotect_win(ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, WinError> {
        unsafe {
            let in_blob = CRYPT_INTEGER_BLOB {
                cbData: ciphertext.len() as u32,
                pbData: ciphertext.as_ptr() as *mut u8,
            };
            let entropy_blob = CRYPT_INTEGER_BLOB {
                cbData: DPAPI_ENTROPY.len() as u32,
                pbData: DPAPI_ENTROPY.as_ptr() as *mut u8,
            };
            let mut out_blob = CRYPT_INTEGER_BLOB::default();

            CryptUnprotectData(
                &in_blob,
                None,
                Some(&entropy_blob),
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
            .map_err(|e| WinError::Api(format!("CryptUnprotectData: {e}")))?;

            let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
            let out = Zeroizing::new(slice.to_vec());
            // Wipe DPAPI heap buffer before freeing.
            std::ptr::write_bytes(out_blob.pbData, 0, out_blob.cbData as usize);
            let _ = LocalFree(HLOCAL(out_blob.pbData as *mut c_void));
            Ok(out)
        }
    }
}
