use clap::Parser;
use std::collections::VecDeque;
use std::sync::Mutex;
use vkey_cli::cli::Cli;
use vkey_cli::client::{CliError, DaemonClient, map_rpc_error, resolve_vkey_bin, start_daemon_and_wait};
use vkey_cli::output::{sanitize_terminal_multiline, sanitize_terminal_text};
use vkey_cli::vault_ops::{ItemFilter, extract_field, filter_items, resolve_item_id};
use vkey_cli::{Prompter, execute};
use vkey_core::{SshKeySummary, VaultFolder, VaultItem, VaultItemKind};
use vkey_ipc::{AgentPipeStatus, DaemonStatus, RpcRequest, RpcResponse, SecretString, UpdateInfo};

fn sample_status(unlocked: bool) -> DaemonStatus {
    DaemonStatus {
        unlocked,
        session_id: unlocked.then_some(42),
        email: "alice@example.com".into(),
        server_url: "https://vault.example.com".into(),
        key_count: 1,
        item_count: 3,
        cache_bytes: 1024,
        last_sync_at: Some(1_700_000_000),
        last_sync_failed: false,
        sync_revision: 5,
        vault_revision: 5,
        agent_pipe: AgentPipeStatus::Listening {
            pipe_name: r"\\.\pipe\openssh-ssh-agent".into(),
        },
        windows_hello_available: true,
        windows_hello_enabled: true,
        has_dpapi_wrapped_key: true,
        session_monitor_active: true,
        update: UpdateInfo {
            current_version: "0.2.4".into(),
            current_channel: vkey_core::UpdateChannel::Stable,
            checked_channel: Some(vkey_core::UpdateChannel::Stable),
            available_version: None,
            available_channel: None,
            release_notes: None,
            ready_to_apply: false,
        },
    }
}

fn sample_folders() -> Vec<VaultFolder> {
    vec![
        VaultFolder {
            id: "f-work".into(),
            name: "Work".into(),
        },
        VaultFolder {
            id: "f-personal".into(),
            name: "Über Personal".into(),
        },
    ]
}

fn sample_items() -> Vec<VaultItem> {
    vec![
        VaultItem {
            id: "item-gh".into(),
            kind: VaultItemKind::Login,
            name: "GitHub".into(),
            folder_id: Some("f-work".into()),
            favorite: true,
            revision_date: None,
            notes: Some("Main repo login".into()),
            username: Some("alice".into()),
            password: Some("s3cr3t-pass!".into()),
            totp_secret: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into()),
            uris: vec!["https://github.com".into(), "https://gist.github.com".into()],
            password_history: vec![],
            cardholder_name: None,
            card_brand: None,
            card_number: None,
            card_exp_month: None,
            card_exp_year: None,
            card_code: None,
            identity_full_name: None,
            identity_email: None,
            identity_phone: None,
            identity_company: None,
            ssh_algorithm: None,
            ssh_fingerprint: None,
            ssh_public_key: None,
        },
        VaultItem {
            id: "item-card".into(),
            kind: VaultItemKind::Card,
            name: "Café Visa".into(),
            folder_id: Some("f-personal".into()),
            favorite: false,
            revision_date: None,
            notes: None,
            username: None,
            password: None,
            totp_secret: None,
            uris: vec![],
            password_history: vec![],
            cardholder_name: Some("Alice Smith".into()),
            card_brand: Some("Visa".into()),
            card_number: Some("4111111111114242".into()),
            card_exp_month: Some("12".into()),
            card_exp_year: Some("2029".into()),
            card_code: Some("999".into()),
            identity_full_name: None,
            identity_email: None,
            identity_phone: None,
            identity_company: None,
            ssh_algorithm: None,
            ssh_fingerprint: None,
            ssh_public_key: None,
        },
        VaultItem {
            id: "item-ssh".into(),
            kind: VaultItemKind::SshKey,
            name: "Prod Bastion".into(),
            folder_id: Some("f-work".into()),
            favorite: true,
            revision_date: None,
            notes: None,
            username: None,
            password: None,
            totp_secret: None,
            uris: vec![],
            password_history: vec![],
            cardholder_name: None,
            card_brand: None,
            card_number: None,
            card_exp_month: None,
            card_exp_year: None,
            card_code: None,
            identity_full_name: None,
            identity_email: None,
            identity_phone: None,
            identity_company: None,
            ssh_algorithm: Some("ssh-ed25519".into()),
            ssh_fingerprint: Some("SHA256:abcdef123456".into()),
            ssh_public_key: Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest alice@prod".into()),
        },
    ]
}

struct MockClient {
    responses: Mutex<VecDeque<Result<RpcResponse, CliError>>>,
    requests: Mutex<Vec<RpcRequest>>,
}

impl MockClient {
    fn new(responses: Vec<Result<RpcResponse, CliError>>) -> Self {
        Self {
            responses: Mutex::new(responses.into()),
            requests: Mutex::new(Vec::new()),
        }
    }

    fn recorded_requests(&self) -> Vec<RpcRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl DaemonClient for MockClient {
    fn call(&self, req: RpcRequest) -> Result<RpcResponse, CliError> {
        self.requests.lock().unwrap().push(req);
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .expect("MockClient ran out of responses")
    }
}

#[derive(Default)]
struct MockPrompter {
    texts: VecDeque<String>,
    passwords: VecDeque<String>,
    stdin_passwords: VecDeque<String>,
    confirms: VecDeque<bool>,
}

impl Prompter for MockPrompter {
    fn prompt_text(&mut self, _prompt: &str) -> Result<String, CliError> {
        Ok(self.texts.pop_front().unwrap_or_default())
    }

    fn prompt_password(&mut self, _prompt: &str) -> Result<SecretString, CliError> {
        Ok(SecretString(self.passwords.pop_front().unwrap_or_default()))
    }

    fn read_password_stdin(&mut self) -> Result<SecretString, CliError> {
        Ok(SecretString(
            self.stdin_passwords.pop_front().unwrap_or_default(),
        ))
    }

    fn confirm(&mut self, _prompt: &str) -> Result<bool, CliError> {
        Ok(self.confirms.pop_front().unwrap_or(false))
    }
}

#[test]
fn cli_parses_subcommands_and_enforces_conflicts_and_bounds() {
    let c = Cli::try_parse_from(["vkey-cli", "--json", "status"]).unwrap();
    assert!(c.json);
    assert!(!c.quiet);

    let c = Cli::try_parse_from(["vkey-cli", "ls", "--kind", "login", "--favorites"]).unwrap();
    assert!(!c.json);

    let c = Cli::try_parse_from(["vkey-cli", "get", "GitHub", "--field", "password", "--json"])
        .unwrap();
    assert!(c.json);

    // Conflicts
    assert!(Cli::try_parse_from(["vkey-cli", "unlock", "--hello", "--password-stdin"]).is_err());
    assert!(Cli::try_parse_from(["vkey-cli", "unlock", "--hello", "--totp", "123456"]).is_err());
    assert!(Cli::try_parse_from(["vkey-cli", "keys", "--public", "--json"]).is_err());
    assert!(Cli::try_parse_from(["vkey-cli", "totp", "GitHub", "--raw", "--json"]).is_err());

    // Timeout bounds (1..=300)
    assert!(Cli::try_parse_from(["vkey-cli", "start", "--timeout", "0"]).is_err());
    assert!(Cli::try_parse_from(["vkey-cli", "start", "--timeout", "999999"]).is_err());
    assert!(Cli::try_parse_from(["vkey-cli", "start", "--timeout", "30"]).is_ok());

    // Plain `--password` must NOT exist
    assert!(Cli::try_parse_from(["vkey-cli", "login", "--password", "secret"]).is_err());
}

#[test]
fn filter_and_resolve_items_support_unicode_case_and_ambiguity() {
    let folders = sample_folders();
    let items = sample_items();
    let summaries: Vec<_> = items.iter().map(VaultItem::summary).collect();

    assert_eq!(resolve_item_id(&summaries, "item-gh").unwrap(), "item-gh");
    assert_eq!(resolve_item_id(&summaries, "github").unwrap(), "item-gh");
    // Unicode case-insensitive match ("CAFÉ VISA" -> "Café Visa")
    assert_eq!(resolve_item_id(&summaries, "CAFÉ VISA").unwrap(), "item-card");
    assert!(matches!(
        resolve_item_id(&summaries, "nonexistent"),
        Err(CliError::NotFound(_))
    ));

    let mut dup = summaries.clone();
    let mut second_gh = summaries[0].clone();
    second_gh.id = "item-gh-2".into();
    dup.push(second_gh);
    let err = resolve_item_id(&dup, "GitHub").unwrap_err();
    assert!(matches!(err, CliError::AmbiguousItem(_)));
    assert_eq!(err.exit_code(), 2);

    // Unicode folder match ("über personal")
    let filtered = filter_items(
        &summaries,
        &folders,
        &ItemFilter {
            folder: Some("über personal"),
            ..Default::default()
        },
    );
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].id, "item-card");
}

#[test]
fn extract_field_covers_all_kinds_and_totp() {
    let items = sample_items();
    assert_eq!(extract_field(&items[0], "username").unwrap().as_str(), "alice");
    assert_eq!(
        extract_field(&items[0], "password").unwrap().as_str(),
        "s3cr3t-pass!"
    );
    assert_eq!(
        extract_field(&items[0], "uri").unwrap().as_str(),
        "https://github.com"
    );
    let totp = extract_field(&items[0], "totp").unwrap();
    assert_eq!(totp.len(), 6);
    assert!(totp.chars().all(|c| c.is_ascii_digit()));

    assert_eq!(extract_field(&items[1], "card_exp").unwrap().as_str(), "12/2029");
    assert_eq!(extract_field(&items[1], "cvv").unwrap().as_str(), "999");

    assert_eq!(
        extract_field(&items[2], "public_key").unwrap().as_str(),
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest alice@prod"
    );

    assert!(matches!(
        extract_field(&items[0], "unknown_field"),
        Err(CliError::InvalidField { .. })
    ));
    assert!(matches!(
        extract_field(&items[2], "password"),
        Err(CliError::MissingField { .. })
    ));
}

#[test]
fn status_reports_stopped_cleanly_in_human_and_json_modes() {
    let client = MockClient::new(vec![Err(CliError::DaemonNotRunning)]);
    let cli = Cli::try_parse_from(["vkey-cli", "status"]).unwrap();
    let mut prompter = MockPrompter::default();
    let out = execute(&cli, &client, &mut prompter).unwrap().unwrap();
    assert!(out.contains("stopped"));

    let client = MockClient::new(vec![Err(CliError::DaemonNotRunning)]);
    let cli = Cli::try_parse_from(["vkey-cli", "--json", "status"]).unwrap();
    let out = execute(&cli, &client, &mut prompter).unwrap().unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(parsed["running"], false);
}

#[test]
fn get_masks_secrets_in_both_human_and_json_modes_unless_revealed() {
    let folders = sample_folders();
    let items = sample_items();
    let summaries: Vec<_> = items.iter().map(VaultItem::summary).collect();

    // 1. Human mode without --reveal: masks password, TOTP, and notes
    let client = MockClient::new(vec![
        Ok(RpcResponse::Status(sample_status(true))),
        Ok(RpcResponse::Vault {
            folders: folders.clone(),
            items: summaries.clone(),
        }),
        Ok(RpcResponse::VaultItem(items[0].clone())),
    ]);
    let cli = Cli::try_parse_from(["vkey-cli", "get", "GitHub"]).unwrap();
    let mut prompter = MockPrompter::default();
    let out = execute(&cli, &client, &mut prompter).unwrap().unwrap();
    assert!(!out.contains("s3cr3t-pass!"));
    assert!(!out.contains("Main repo login"));
    assert!(out.contains("••••••••"));

    // Verify session-bound RPCs were used
    let reqs = client.recorded_requests();
    assert!(matches!(reqs[0], RpcRequest::Status));
    assert!(matches!(
        reqs[1],
        RpcRequest::ListVaultForSession {
            expected_session_id: 42
        }
    ));
    assert!(matches!(
        reqs[2],
        RpcRequest::GetVaultItemForSession {
            expected_session_id: 42,
            ..
        }
    ));

    // 2. JSON mode without --reveal: masks password, totp_secret, notes
    let client = MockClient::new(vec![
        Ok(RpcResponse::Status(sample_status(true))),
        Ok(RpcResponse::Vault {
            folders: folders.clone(),
            items: summaries.clone(),
        }),
        Ok(RpcResponse::VaultItem(items[0].clone())),
    ]);
    let cli = Cli::try_parse_from(["vkey-cli", "get", "GitHub", "--json"]).unwrap();
    let out = execute(&cli, &client, &mut prompter).unwrap().unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(parsed["revealed"], false);
    assert_eq!(parsed["password"], "••••••••");
    assert_eq!(parsed["totp_secret"], "••••••••");
    assert_eq!(parsed["notes"], "••••••••");

    // 3. JSON mode WITH --reveal: exposes plaintext
    let client = MockClient::new(vec![
        Ok(RpcResponse::Status(sample_status(true))),
        Ok(RpcResponse::Vault {
            folders,
            items: summaries,
        }),
        Ok(RpcResponse::VaultItem(items[0].clone())),
    ]);
    let cli = Cli::try_parse_from(["vkey-cli", "get", "GitHub", "--json", "--reveal"]).unwrap();
    let out = execute(&cli, &client, &mut prompter).unwrap().unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(parsed["revealed"], true);
    assert_eq!(parsed["password"], "s3cr3t-pass!");
    assert_eq!(parsed["notes"], "Main repo login");
}

#[test]
fn unlock_handles_2fa_hidden_prompt_and_retry() {
    let client = MockClient::new(vec![
        Ok(RpcResponse::TwoFactorRequired {
            providers: vec!["Authenticator".into()],
        }),
        Ok(RpcResponse::Ok {
            message: "已解锁".into(),
        }),
    ]);
    let mut prompter = MockPrompter {
        // First prompt_password = master password, second prompt_password = hidden 2FA code
        passwords: vec!["master-pw".into(), "123456".into()].into(),
        ..Default::default()
    };
    let cli = Cli::try_parse_from(["vkey-cli", "unlock", "--no-autostart"]).unwrap();
    let out = execute(&cli, &client, &mut prompter).unwrap().unwrap();
    assert!(out.contains("已解锁"));

    let reqs = client.recorded_requests();
    assert_eq!(reqs.len(), 2);
    assert!(matches!(
        &reqs[0],
        RpcRequest::UnlockWithPassword { totp_code: None, .. }
    ));
    assert!(matches!(
        &reqs[1],
        RpcRequest::UnlockWithPassword {
            totp_code: Some(code),
            ..
        } if code.0 == "123456"
    ));
}

#[test]
fn keys_public_outputs_raw_openssh_keys() {
    let client = MockClient::new(vec![Ok(RpcResponse::Keys(vec![SshKeySummary {
        id: "k1".into(),
        name: "Work".into(),
        algorithm: "ssh-ed25519".into(),
        fingerprint: "SHA256:xyz".into(),
        public_key_openssh: "ssh-ed25519 AAAA work@host".into(),
    }]))]);
    let cli = Cli::try_parse_from(["vkey-cli", "keys", "--public"]).unwrap();
    let mut prompter = MockPrompter::default();
    let out = execute(&cli, &client, &mut prompter).unwrap().unwrap();
    assert_eq!(out.as_str(), "ssh-ed25519 AAAA work@host");
}

#[test]
fn logout_cancel_returns_cancelled_error_and_yes_proceeds() {
    let client = MockClient::new(vec![]);
    let mut prompter = MockPrompter {
        confirms: vec![false].into(),
        ..Default::default()
    };
    let cli = Cli::try_parse_from(["vkey-cli", "logout"]).unwrap();
    let err = execute(&cli, &client, &mut prompter).unwrap_err();
    assert!(matches!(err, CliError::Cancelled(_)));
    assert_eq!(err.exit_code(), 6);
    assert!(client.recorded_requests().is_empty());

    let client = MockClient::new(vec![Ok(RpcResponse::Ok {
        message: "已登出".into(),
    })]);
    let cli = Cli::try_parse_from(["vkey-cli", "logout", "--yes"]).unwrap();
    let out = execute(&cli, &client, &mut prompter).unwrap().unwrap();
    assert!(out.contains("已登出"));
}

#[test]
fn map_rpc_error_and_terminal_sanitization_behave_accurately() {
    assert!(matches!(
        map_rpc_error("Vault 未解锁或会话已变更，请重新登录".into()),
        CliError::VaultLocked
    ));
    assert!(matches!(
        map_rpc_error("Vault 已锁定，请先解锁".into()),
        CliError::VaultLocked
    ));
    // Must NOT misclassify "blocked" or "unlocked" as VaultLocked
    assert!(matches!(
        map_rpc_error("request blocked by server".into()),
        CliError::RpcError(_)
    ));
    assert!(matches!(
        map_rpc_error("already unlocked".into()),
        CliError::RpcError(_)
    ));

    let sanitized = sanitize_terminal_text("evil\x1b[31mred\r\nfake");
    assert!(!sanitized.contains('\x1b'));
    assert!(!sanitized.contains('\r'));
    assert!(!sanitized.contains('\n'));

    let multi = sanitize_terminal_multiline("line1\x1b[31m\nline2\r");
    assert!(multi.contains('\n'));
    assert!(!multi.contains('\x1b'));
    assert!(!multi.contains('\r'));
}

#[test]
fn resolve_vkey_bin_rejects_bare_filenames_and_canonicalizes_explicit_paths() {
    // Bare filename must be rejected to prevent PATH lookup
    let err = resolve_vkey_bin(Some(std::path::Path::new("vkey.exe"))).unwrap_err();
    assert!(err.to_string().contains("裸文件名"));

    // Explicit path to an existing file resolves to canonical absolute path
    let curr = std::env::current_exe().unwrap();
    let resolved = resolve_vkey_bin(Some(&curr)).unwrap();
    assert!(resolved.is_absolute());
}

#[test]
fn start_daemon_surfaces_auth_failure_immediately() {
    let client = MockClient::new(vec![Err(CliError::AuthFailed)]);
    let err = start_daemon_and_wait(&client, None, std::time::Duration::from_secs(2)).unwrap_err();
    assert!(matches!(err, CliError::AuthFailed));
}

#[cfg(unix)]
#[tokio::test]
async fn end_to_end_hmac_ipc_client_against_mock_unix_daemon() {
    use tokio::net::UnixListener;
    use uuid::Uuid;
    use vkey_cli::client::IpcDaemonClient;
    use vkey_ipc::{
        IpcRequestEnvelope, IpcResponseEnvelope, compute_server_proof, read_ipc_async,
        verify_client_proof, write_ipc_async,
    };

    let dir = std::env::temp_dir().join(format!("vkey-cli-e2e-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let sock_path = dir.join("ctl.sock");
    let token_path = dir.join("ipc.token");
    let token = "e2e-hmac-secret-token-0123456789abcdef";
    std::fs::write(&token_path, token).unwrap();

    let listener = UnixListener::bind(&sock_path).unwrap();
    let server_token = token.to_string();

    let srv = tokio::spawn(async move {
        // 1: status, 2: totp -> status + ListVaultForSession + GetVaultItemForSession
        for _ in 0..4 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let env1: IpcRequestEnvelope = read_ipc_async(&mut stream).await.unwrap().unwrap();
            let client_nonce = match env1 {
                IpcRequestEnvelope::Challenge { client_nonce } => client_nonce,
                _ => panic!("expected Challenge"),
            };
            let server_nonce = "server-nonce-1234".to_string();
            let server_proof = compute_server_proof(&server_token, &client_nonce, &server_nonce);
            write_ipc_async(
                &mut stream,
                &IpcResponseEnvelope::ChallengeResponse {
                    server_nonce: server_nonce.clone(),
                    server_proof,
                },
            )
            .await
            .unwrap();

            let env2: IpcRequestEnvelope = read_ipc_async(&mut stream).await.unwrap().unwrap();
            let req: RpcRequest = match env2 {
                IpcRequestEnvelope::Call {
                    client_proof,
                    request_json,
                } => {
                    assert!(verify_client_proof(
                        &server_token,
                        &client_nonce,
                        &server_nonce,
                        &request_json.0,
                        &client_proof
                    ));
                    serde_json::from_str(&request_json.0).unwrap()
                }
                _ => panic!("expected Call"),
            };

            let resp = match req {
                RpcRequest::Status => RpcResponse::Status(sample_status(true)),
                RpcRequest::ListVaultForSession {
                    expected_session_id: 42,
                } => RpcResponse::Vault {
                    folders: sample_folders(),
                    items: sample_items().iter().map(VaultItem::summary).collect(),
                },
                RpcRequest::GetVaultItemForSession {
                    id,
                    expected_session_id: 42,
                    ..
                } => {
                    let found = sample_items().into_iter().find(|i| i.id == id).unwrap();
                    RpcResponse::VaultItem(found)
                }
                other => panic!("unexpected RPC in test: {other:?}"),
            };

            write_ipc_async(&mut stream, &IpcResponseEnvelope::Response { response: resp })
                .await
                .unwrap();
        }
    });

    let client = IpcDaemonClient::with_endpoint(sock_path.to_string_lossy().into_owned(), token_path);
    let mut prompter = MockPrompter::default();

    // 1. status --json
    let cli = Cli::try_parse_from(["vkey-cli", "--json", "status"]).unwrap();
    let out = tokio::task::spawn_blocking({
        let client = client.clone();
        move || execute(&cli, &client, &mut MockPrompter::default())
    })
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    let status_json: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(status_json["running"], true);
    assert_eq!(status_json["status"]["unlocked"], true);

    // 2. totp --raw (triggers Status + ListVaultForSession + GetVaultItemForSession)
    let cli = Cli::try_parse_from(["vkey-cli", "totp", "GitHub", "--raw"]).unwrap();
    let out = tokio::task::spawn_blocking(move || execute(&cli, &client, &mut prompter))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(out.len(), 6);
    assert!(out.chars().all(|c| c.is_ascii_digit()));

    srv.await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn format_status_displays_snapshot_and_cross_channel_versions_accurately() {
    let stable_checked = vkey_cli::output::format_status(Some(&sample_status(true)), false);
    assert!(stable_checked.contains("Version:     v0.2.4 (up to date)"));

    let mut snap = sample_status(true);
    snap.update = UpdateInfo {
        current_version: "a1b2c3d".into(),
        current_channel: vkey_core::UpdateChannel::Snapshot,
        checked_channel: None,
        available_version: Some("0.3.0".into()),
        available_channel: Some(vkey_core::UpdateChannel::Stable),
        release_notes: None,
        ready_to_apply: true,
    };
    let cross_out = vkey_cli::output::format_status(Some(&snap), false);
    assert!(cross_out.contains("Version:     a1b2c3d [snapshot] -> v0.3.0 [stable] available"));

    snap.update.available_version = None;
    snap.update.available_channel = None;
    let unchecked_out = vkey_cli::output::format_status(Some(&snap), false);
    assert!(unchecked_out.contains("Version:     a1b2c3d [snapshot]"));
    assert!(!unchecked_out.contains("(up to date)"));
}
