#![allow(unsafe_code)]

pub mod hello;
pub mod pipe;
pub mod session;
pub mod startup;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum WinError {
    #[error("Windows API error: {0}")]
    Api(String),
    #[error("named pipe is busy (Windows ssh-agent running: {openssh_service_running})")]
    PipeBusy { openssh_service_running: bool },
    #[error("Windows Hello is unavailable on this system")]
    HelloUnavailable,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
