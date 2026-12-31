use clap::Parser;
use clap::error::ErrorKind;
use std::io::{self, Write};
use std::process::ExitCode;
use vkey_cli::cli::Cli;
use vkey_cli::client::IpcDaemonClient;
use vkey_cli::output::sanitize_terminal_multiline;
use vkey_cli::{TerminalPrompter, execute};
use zeroize::Zeroize;

fn main() -> ExitCode {
    let mut raw_args: Vec<String> = std::env::args().collect();
    let wants_json_on_parse_err = raw_args
        .iter()
        .skip(1)
        .take_while(|a| a.as_str() != "--")
        .any(|a| a == "--json");

    let parse_res = Cli::try_parse_from(&raw_args);
    for arg in &mut raw_args {
        arg.zeroize();
    }

    let cli = match parse_res {
        Ok(cli) => cli,
        Err(err) => {
            if matches!(
                err.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) {
                let _ = write_stdout_line(&err.to_string());
                return ExitCode::SUCCESS;
            }
            if wants_json_on_parse_err {
                let payload = serde_json::json!({
                    "ok": false,
                    "exit_code": 2,
                    "error": err.to_string().trim(),
                });
                let _ = write_stderr_line(
                    &serde_json::to_string_pretty(&payload)
                        .unwrap_or_else(|_| err.to_string()),
                );
            } else {
                let _ = write_stderr_line(&sanitize_terminal_multiline(err.to_string().trim_end()));
            }
            return ExitCode::from(2);
        }
    };

    let client = IpcDaemonClient::new();
    let mut prompter = TerminalPrompter;

    match execute(&cli, &client, &mut prompter) {
        Ok(Some(out)) => match write_stdout_line(out.as_str()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
            Err(e) => {
                let _ = write_stderr_line(&format!("error: 写入标准输出失败: {e}"));
                ExitCode::from(1)
            }
        },
        Ok(None) => ExitCode::SUCCESS,
        Err(err) => {
            let code = err.exit_code();
            if cli.json {
                let payload = serde_json::json!({
                    "ok": false,
                    "exit_code": code,
                    "error": err.to_string(),
                });
                let _ = write_stderr_line(
                    &serde_json::to_string_pretty(&payload)
                        .unwrap_or_else(|_| err.to_string()),
                );
            } else {
                let _ = write_stderr_line(&format!(
                    "error: {}",
                    sanitize_terminal_multiline(&err.to_string())
                ));
            }
            ExitCode::from(code.clamp(1, 255) as u8)
        }
    }
}

fn write_stdout_line(s: &str) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{s}")
}

fn write_stderr_line(s: &str) -> io::Result<()> {
    let mut stderr = io::stderr().lock();
    writeln!(stderr, "{s}")
}
