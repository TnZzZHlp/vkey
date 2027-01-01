pub mod cli;
pub mod client;
pub mod output;
pub mod vault_ops;

use std::io::{self, BufRead, Write};
use std::time::Duration;
use vkey_core::config::DEFAULT_SERVER_URL;
use vkey_core::{VkeyConfig, compute_totp_now};
use vkey_ipc::{RpcRequest, RpcResponse, SecretString};
use zeroize::Zeroizing;

use crate::cli::{
    Cli, Command, GetArgs, KeysArgs, ListArgs, LoginArgs, LogoutArgs, SearchArgs, StartArgs,
    TotpArgs, UnlockArgs,
};
use crate::client::{CliError, DaemonClient, launch_ui, map_rpc_error, start_daemon_and_wait};
use crate::output::{
    format_item_detail, format_item_list, format_keys, format_ok_message, format_status,
    format_totp,
};
use crate::vault_ops::{ItemFilter, extract_field, filter_items, resolve_item_id};

/// Abstraction over interactive prompts and stdin reading so commands are unit-testable.
pub trait Prompter {
    fn prompt_text(&mut self, prompt: &str) -> Result<String, CliError>;
    fn prompt_password(&mut self, prompt: &str) -> Result<SecretString, CliError>;
    fn read_password_stdin(&mut self) -> Result<SecretString, CliError>;
    fn confirm(&mut self, prompt: &str) -> Result<bool, CliError>;
}

pub struct TerminalPrompter;

impl Prompter for TerminalPrompter {
    fn prompt_text(&mut self, prompt: &str) -> Result<String, CliError> {
        let mut stderr = io::stderr();
        write!(stderr, "{prompt}")
            .and_then(|()| stderr.flush())
            .map_err(|e| CliError::Message(format!("输出提示失败: {e}")))?;
        let mut line = String::new();
        io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| CliError::Message(format!("读取输入失败: {e}")))?;
        Ok(line.trim().to_string())
    }

    fn prompt_password(&mut self, prompt: &str) -> Result<SecretString, CliError> {
        let pw = rpassword::prompt_password(prompt)
            .map_err(|e| CliError::Message(format!("读取敏感输入失败: {e}")))?;
        Ok(SecretString(pw))
    }

    fn read_password_stdin(&mut self) -> Result<SecretString, CliError> {
        let mut line = Zeroizing::new(String::new());
        io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| CliError::Message(format!("从标准输入读取密码失败: {e}")))?;
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]).to_string();
        if trimmed.is_empty() {
            return Err(CliError::Message("标准输入中的密码为空".into()));
        }
        Ok(SecretString(trimmed))
    }

    fn confirm(&mut self, prompt: &str) -> Result<bool, CliError> {
        let ans = self.prompt_text(&format!("{prompt} [y/N]: "))?;
        Ok(matches!(ans.to_ascii_lowercase().as_str(), "y" | "yes"))
    }
}

/// Executes a parsed `Cli` invocation and returns stdout output (if any) in a zeroizing buffer.
pub fn execute<C: DaemonClient, P: Prompter>(
    cli: &Cli,
    client: &C,
    prompter: &mut P,
) -> Result<Option<Zeroizing<String>>, CliError> {
    match &cli.command {
        Command::Status => cmd_status(cli, client),
        Command::Start(args) => cmd_start(cli, client, args),
        Command::Stop => cmd_stop(cli, client),
        Command::Ui => cmd_ui(cli, client),
        Command::Login(args) => cmd_login(cli, client, prompter, args),
        Command::Unlock(args) => cmd_unlock(cli, client, prompter, args),
        Command::Lock => cmd_lock(cli, client),
        Command::Sync => cmd_sync(cli, client),
        Command::Logout(args) => cmd_logout(cli, client, prompter, args),
        Command::Keys(args) => cmd_keys(cli, client, args),
        Command::List(args) => cmd_list(cli, client, args),
        Command::Search(args) => cmd_search(cli, client, args),
        Command::Get(args) => cmd_get(cli, client, args),
        Command::Totp(args) => cmd_totp(cli, client, args),
    }
}

fn cmd_status<C: DaemonClient>(
    cli: &Cli,
    client: &C,
) -> Result<Option<Zeroizing<String>>, CliError> {
    match client.call(RpcRequest::Status) {
        Ok(RpcResponse::Status(status)) => Ok(Some(format_status(Some(&status), cli.json))),
        Ok(RpcResponse::Error { message }) => Err(map_rpc_error(message)),
        Ok(_) => Err(CliError::Message("Daemon 返回了非预期的状态响应".into())),
        Err(CliError::DaemonNotRunning) => Ok(Some(format_status(None, cli.json))),
        Err(err) => Err(err),
    }
}

fn cmd_start<C: DaemonClient>(
    cli: &Cli,
    client: &C,
    args: &StartArgs,
) -> Result<Option<Zeroizing<String>>, CliError> {
    let started = start_daemon_and_wait(
        client,
        cli.vkey_bin.as_deref(),
        Duration::from_secs(args.timeout),
    )?;
    if cli.quiet && !cli.json {
        return Ok(None);
    }
    let msg = if started {
        "vkey-daemon 已启动并就绪"
    } else {
        "vkey-daemon 已在运行"
    };
    Ok(Some(format_ok_message(msg, cli.json)))
}

fn cmd_stop<C: DaemonClient>(
    cli: &Cli,
    client: &C,
) -> Result<Option<Zeroizing<String>>, CliError> {
    match client.call(RpcRequest::Shutdown)? {
        RpcResponse::Ok { message } => {
            if cli.quiet && !cli.json {
                Ok(None)
            } else {
                Ok(Some(format_ok_message(&message, cli.json)))
            }
        }
        RpcResponse::Error { message } => Err(map_rpc_error(message)),
        _ => Err(CliError::Message("Daemon 返回了非预期的停止响应".into())),
    }
}

fn cmd_ui<C: DaemonClient>(cli: &Cli, client: &C) -> Result<Option<Zeroizing<String>>, CliError> {
    // Ensure vkey-daemon is running first so `--ui` never opens against a missing daemon.
    let _ = start_daemon_and_wait(client, cli.vkey_bin.as_deref(), Duration::from_secs(5))?;
    launch_ui(cli.vkey_bin.as_deref())?;
    if cli.quiet && !cli.json {
        Ok(None)
    } else {
        Ok(Some(format_ok_message("已打开 VKey 图形界面", cli.json)))
    }
}

fn cmd_login<C: DaemonClient, P: Prompter>(
    cli: &Cli,
    client: &C,
    prompter: &mut P,
    args: &LoginArgs,
) -> Result<Option<Zeroizing<String>>, CliError> {
    // 1. Validate non-secret config/parameters BEFORE starting daemon or reading secrets.
    let config_path = VkeyConfig::config_path();
    let cfg = VkeyConfig::load_or_default(&config_path).map_err(|e| {
        CliError::Message(format!(
            "读取配置文件失败（{}）: {e}；为防止发送到错误服务器，已拒绝登录",
            config_path.display()
        ))
    })?;

    let server_url = args
        .server
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| {
            if cfg.server_url.trim().is_empty() {
                DEFAULT_SERVER_URL.to_string()
            } else {
                cfg.server_url
            }
        });

    let email = match args.email.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(e) => e.to_string(),
        None if !cfg.email.trim().is_empty() => cfg.email,
        None if args.password_stdin => {
            return Err(CliError::Message(
                "使用 --password-stdin 且尚未配置邮箱时，必须同时指定 --email".into(),
            ));
        }
        None => {
            let input = prompter.prompt_text("Email: ")?;
            if input.is_empty() {
                return Err(CliError::Message("邮箱不能为空".into()));
            }
            input
        }
    };

    // 2. Ensure daemon is ready (with isolated stdio) before reading password.
    if !args.no_autostart {
        let _ = start_daemon_and_wait(client, cli.vkey_bin.as_deref(), Duration::from_secs(5))?;
    }

    // 3. Read master password securely.
    let master_password = if args.password_stdin {
        prompter.read_password_stdin()?
    } else {
        prompter.prompt_password("Master Password: ")?
    };

    let mut totp = args
        .totp
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| SecretString(s.to_string()));

    for attempt in 0..2 {
        let resp = client.call(RpcRequest::Login {
            server_url: server_url.clone(),
            email: email.clone(),
            master_password: master_password.clone(),
            totp_code: totp.clone(),
        })?;

        match resp {
            RpcResponse::Ok { message } => {
                if cli.quiet && !cli.json {
                    return Ok(None);
                }
                return Ok(Some(format_ok_message(&message, cli.json)));
            }
            RpcResponse::TwoFactorRequired { providers }
                if attempt == 0 && totp.is_none() && !args.password_stdin =>
            {
                let code = prompter.prompt_password(&format!(
                    "需要两步验证 ({})，请输入验证码: ",
                    providers.join(", ")
                ))?;
                if code.0.trim().is_empty() {
                    return Err(CliError::Message("未输入两步验证码".into()));
                }
                totp = Some(SecretString(code.0.trim().to_string()));
            }
            RpcResponse::TwoFactorRequired { providers } => {
                return Err(CliError::RpcError(format!(
                    "需要两步验证（{}），请通过 --totp 提供验证码",
                    providers.join(", ")
                )));
            }
            RpcResponse::Error { message } => return Err(map_rpc_error(message)),
            _ => return Err(CliError::Message("Daemon 返回了非预期的登录响应".into())),
        }
    }

    Err(CliError::Message("登录未完成".into()))
}

fn cmd_unlock<C: DaemonClient, P: Prompter>(
    cli: &Cli,
    client: &C,
    prompter: &mut P,
    args: &UnlockArgs,
) -> Result<Option<Zeroizing<String>>, CliError> {
    if !args.no_autostart {
        let _ = start_daemon_and_wait(client, cli.vkey_bin.as_deref(), Duration::from_secs(5))?;
    }

    if args.hello {
        return match client.call(RpcRequest::UnlockWithHello { hwnd: None })? {
            RpcResponse::Ok { message } => {
                if cli.quiet && !cli.json {
                    Ok(None)
                } else {
                    Ok(Some(format_ok_message(&message, cli.json)))
                }
            }
            RpcResponse::Error { message } => Err(map_rpc_error(message)),
            _ => Err(CliError::Message("Daemon 返回了非预期的解锁响应".into())),
        };
    }

    let master_password = if args.password_stdin {
        prompter.read_password_stdin()?
    } else {
        prompter.prompt_password("Master Password: ")?
    };

    let mut totp = args
        .totp
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| SecretString(s.to_string()));

    for attempt in 0..2 {
        let resp = client.call(RpcRequest::UnlockWithPassword {
            master_password: master_password.clone(),
            totp_code: totp.clone(),
        })?;
        match resp {
            RpcResponse::Ok { message } => {
                if cli.quiet && !cli.json {
                    return Ok(None);
                }
                return Ok(Some(format_ok_message(&message, cli.json)));
            }
            RpcResponse::TwoFactorRequired { providers }
                if attempt == 0 && totp.is_none() && !args.password_stdin =>
            {
                let code = prompter.prompt_password(&format!(
                    "需要两步验证 ({})，请输入验证码: ",
                    providers.join(", ")
                ))?;
                if code.0.trim().is_empty() {
                    return Err(CliError::Message("未输入两步验证码".into()));
                }
                totp = Some(SecretString(code.0.trim().to_string()));
            }
            RpcResponse::TwoFactorRequired { providers } => {
                return Err(CliError::RpcError(format!(
                    "需要两步验证（{}），请通过 --totp 提供验证码",
                    providers.join(", ")
                )));
            }
            RpcResponse::Error { message } => return Err(map_rpc_error(message)),
            _ => return Err(CliError::Message("Daemon 返回了非预期的解锁响应".into())),
        }
    }

    Err(CliError::Message("解锁未完成".into()))
}

fn cmd_lock<C: DaemonClient>(
    cli: &Cli,
    client: &C,
) -> Result<Option<Zeroizing<String>>, CliError> {
    match client.call(RpcRequest::Lock)? {
        RpcResponse::Ok { message } => {
            if cli.quiet && !cli.json {
                Ok(None)
            } else {
                Ok(Some(format_ok_message(&message, cli.json)))
            }
        }
        RpcResponse::Error { message } => Err(map_rpc_error(message)),
        _ => Err(CliError::Message("Daemon 返回了非预期的锁定响应".into())),
    }
}

fn cmd_sync<C: DaemonClient>(
    cli: &Cli,
    client: &C,
) -> Result<Option<Zeroizing<String>>, CliError> {
    match client.call(RpcRequest::Sync)? {
        RpcResponse::Ok { message } => {
            if cli.quiet && !cli.json {
                Ok(None)
            } else {
                Ok(Some(format_ok_message(&message, cli.json)))
            }
        }
        RpcResponse::SyncError {
            message,
            relogin_required,
            ..
        } => {
            if relogin_required {
                Err(CliError::RpcError(format!(
                    "{message}（会话已失效，请运行 `vkey-cli login` 重新登录）"
                )))
            } else {
                Err(map_rpc_error(message))
            }
        }
        RpcResponse::Error { message } => Err(map_rpc_error(message)),
        _ => Err(CliError::Message("Daemon 返回了非预期的同步响应".into())),
    }
}

fn cmd_logout<C: DaemonClient, P: Prompter>(
    cli: &Cli,
    client: &C,
    prompter: &mut P,
    args: &LogoutArgs,
) -> Result<Option<Zeroizing<String>>, CliError> {
    if !args.yes && !prompter.confirm("确认登出当前账号并清除本地缓存与 DPAPI 凭据？")? {
        return Err(CliError::Cancelled("已取消登出".into()));
    }
    match client.call(RpcRequest::Logout)? {
        RpcResponse::Ok { message } => {
            if cli.quiet && !cli.json {
                Ok(None)
            } else {
                Ok(Some(format_ok_message(&message, cli.json)))
            }
        }
        RpcResponse::Error { message } => Err(map_rpc_error(message)),
        _ => Err(CliError::Message("Daemon 返回了非预期的登出响应".into())),
    }
}

fn cmd_keys<C: DaemonClient>(
    cli: &Cli,
    client: &C,
    args: &KeysArgs,
) -> Result<Option<Zeroizing<String>>, CliError> {
    let keys = match client.call(RpcRequest::ListKeys)? {
        RpcResponse::Keys(keys) => keys,
        RpcResponse::Error { message } => return Err(map_rpc_error(message)),
        _ => return Err(CliError::Message("Daemon 返回了非预期的密钥列表响应".into())),
    };

    let locked_hint = if keys.is_empty() && !cli.json && !args.public {
        matches!(
            client.call(RpcRequest::Status),
            Ok(RpcResponse::Status(s)) if !s.unlocked
        )
    } else {
        false
    };

    let rendered = format_keys(&keys, args.public, cli.json, locked_hint);
    if rendered.is_empty() {
        Ok(None)
    } else {
        Ok(Some(rendered))
    }
}

fn cmd_list<C: DaemonClient>(
    cli: &Cli,
    client: &C,
    args: &ListArgs,
) -> Result<Option<Zeroizing<String>>, CliError> {
    let session_id = require_unlocked_session_id(client)?;
    let (folders, items) = fetch_vault_list_for_session(client, session_id)?;
    let filter = ItemFilter {
        kind: args.kind.map(Into::into),
        folder: args.folder.as_deref(),
        favorites_only: args.favorites,
        query: None,
    };
    let filtered = filter_items(&items, &folders, &filter);
    Ok(Some(format_item_list(&filtered, &folders, cli.json)))
}

fn cmd_search<C: DaemonClient>(
    cli: &Cli,
    client: &C,
    args: &SearchArgs,
) -> Result<Option<Zeroizing<String>>, CliError> {
    let session_id = require_unlocked_session_id(client)?;
    let (folders, items) = fetch_vault_list_for_session(client, session_id)?;
    let filter = ItemFilter {
        kind: args.kind.map(Into::into),
        folder: args.folder.as_deref(),
        favorites_only: args.favorites,
        query: Some(&args.query),
    };
    let filtered = filter_items(&items, &folders, &filter);
    Ok(Some(format_item_list(&filtered, &folders, cli.json)))
}

fn cmd_get<C: DaemonClient>(
    cli: &Cli,
    client: &C,
    args: &GetArgs,
) -> Result<Option<Zeroizing<String>>, CliError> {
    let session_id = require_unlocked_session_id(client)?;
    let (_, items) = fetch_vault_list_for_session(client, session_id)?;
    let id = resolve_item_id(&items, &args.target)?;
    let item = fetch_vault_item_for_session(client, id, session_id)?;

    if let Some(field) = &args.field {
        let value = extract_field(&item, field)?;
        if cli.json {
            #[derive(serde::Serialize)]
            struct FieldJson<'a> {
                id: &'a str,
                name: &'a str,
                field: &'a str,
                value: &'a str,
            }
            let payload = FieldJson {
                id: &item.id,
                name: &item.name,
                field,
                value: value.as_str(),
            };
            return Ok(Some(Zeroizing::new(
                serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into()),
            )));
        }
        return Ok(Some(value));
    }

    Ok(Some(format_item_detail(&item, args.reveal, cli.json)))
}

fn cmd_totp<C: DaemonClient>(
    cli: &Cli,
    client: &C,
    args: &TotpArgs,
) -> Result<Option<Zeroizing<String>>, CliError> {
    let session_id = require_unlocked_session_id(client)?;
    let (_, items) = fetch_vault_list_for_session(client, session_id)?;
    let id = resolve_item_id(&items, &args.target)?;
    let item = fetch_vault_item_for_session(client, id, session_id)?;

    let secret = item
        .totp_secret
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| CliError::MissingField {
            item: item.name.clone(),
            field: "totp".to_string(),
        })?;
    let (code, remaining) = compute_totp_now(secret)
        .ok_or_else(|| CliError::Message(format!("条目 `{}` 的 TOTP 密钥无效", item.name)))?;
    let code = Zeroizing::new(code);

    Ok(Some(format_totp(&item, code, remaining, args.raw, cli.json)))
}

fn require_unlocked_session_id<C: DaemonClient>(client: &C) -> Result<u64, CliError> {
    match client.call(RpcRequest::Status)? {
        RpcResponse::Status(status) => {
            if !status.unlocked {
                return Err(CliError::VaultLocked);
            }
            status.session_id.ok_or(CliError::VaultLocked)
        }
        RpcResponse::Error { message } => Err(map_rpc_error(message)),
        _ => Err(CliError::Message("Daemon 返回了非预期的状态响应".into())),
    }
}

fn fetch_vault_list_for_session<C: DaemonClient>(
    client: &C,
    expected_session_id: u64,
) -> Result<(Vec<vkey_core::VaultFolder>, Vec<vkey_core::VaultItemSummary>), CliError> {
    match client.call(RpcRequest::ListVaultForSession {
        expected_session_id,
    })? {
        RpcResponse::Vault { folders, items } => Ok((folders, items)),
        RpcResponse::Error { message } => Err(map_rpc_error(message)),
        _ => Err(CliError::Message("Daemon 返回了非预期的保险库列表响应".into())),
    }
}

fn fetch_vault_item_for_session<C: DaemonClient>(
    client: &C,
    id: String,
    expected_session_id: u64,
) -> Result<vkey_core::VaultItem, CliError> {
    match client.call(RpcRequest::GetVaultItemForSession {
        id,
        expected_session_id,
        touch_activity: true,
    })? {
        RpcResponse::VaultItem(item) => Ok(item),
        RpcResponse::Error { message } => Err(map_rpc_error(message)),
        _ => Err(CliError::Message("Daemon 返回了非预期的条目详情响应".into())),
    }
}
