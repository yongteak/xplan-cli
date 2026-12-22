//! CLI authentication commands (`login`, `logout`, `whoami`, `auth *`) and unified remote/local `doctor` (`BL-CLI-011`).
//!
//! Security invariants:
//! - `INV-CLI-01`: Raw `xp_pat_` tokens are stored only in `SecretStore` and never written to `config.toml`, stdout, or stderr.
//! - Fail-Closed: Keyring store/read errors return `secret_store_error` without falling back to plaintext files.
//! - CLI-First ADR: Communicates strictly via the v2 HTTP API and never reads or shares Tauri desktop sessions (`mcp-session.json`).

use std::fmt::Write as _;
use std::io::{self, Write as _};
use std::path::Path;
use std::process::Command as ProcessCommand;
use std::time::{Duration, Instant};

use chrono::Utc;
use clap::{Args, Subcommand, ValueEnum};
use serde_json::{json, Value};
use xplanner_domain::StorageProvider;
use xplanner_service::{AppConfig, AppService};

use crate::client_config::{
    is_legacy_server_config_file, load_client_config, make_safe_token_hint, save_client_config,
    validate_profile_name, ProfileMeta,
};
use crate::daemon;
use crate::http_client::{ClientRuntime, RemoteHttpClient};
use crate::protocol::{
    env_var_with_fallback, require_confirmation, resolve_locale, sanitize_pat, CliError, ErrorCode,
    GlobalOpts,
};
use crate::secret_store::{resolve_auth_token, SecretStore, SecretStoreError};

/// Default device login polling interval (2 seconds).
pub(crate) const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(2);
/// Default device login maximum wait time (10 minutes).
pub(crate) const DEFAULT_LOGIN_MAX_WAIT: Duration = Duration::from_secs(600);

/// Arguments for `xplan login` (inherits global `--host` and `-p/--profile`).
#[derive(Debug, Clone, Args)]
pub(crate) struct LoginArgs {
    /// Disable automatically opening the default web browser
    #[arg(long, default_value_t = false)]
    pub(crate) no_browser: bool,
    /// Also request the `admin` scope (displays an elevated-risk warning badge on the web approval screen)
    #[arg(long, default_value_t = false)]
    pub(crate) admin: bool,
}

/// Arguments for `xplan logout` (inherits global `-p/--profile`).
#[derive(Debug, Clone, Args)]
pub(crate) struct LogoutArgs {
    /// Skip remote server PAT revocation and remove only the local keyring secret and profile metadata
    #[arg(long, default_value_t = false)]
    pub(crate) local_only: bool,
}

/// Filter values for `xplan auth pats --client-type`.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum PatClientTypeFilter {
    Cli,
    Desktop,
    Pat,
}

impl PatClientTypeFilter {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::Desktop => "desktop",
            Self::Pat => "pat",
        }
    }
}

/// Subcommands for `xplan auth`.
#[derive(Debug, Subcommand)]
pub(crate) enum AuthAction {
    /// Log in to a remote `XPlanFlow` server using a 6-digit device code and store the token in the OS keyring
    Login(LoginArgs),
    /// Revoke the remote PAT and remove the local OS keyring secret and profile
    Logout(LogoutArgs),
    /// Show the current authenticated user, active profile, workspace, plan, and capabilities
    Whoami,
    /// List saved CLI authentication profiles
    Ls,
    /// Switch the active authentication profile
    Switch {
        /// Profile name to activate
        profile: String,
    },
    /// Remove an authentication profile and its OS keyring secret
    Rm {
        /// Profile name to delete
        profile: String,
        /// Skip confirmation in non-interactive mode
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
    /// Show current authentication status, active profile, OS keyring backend, and server auth status
    Status,
    /// List active login sessions or revoke a specific session
    Sessions {
        /// Session ID to revoke
        #[arg(long)]
        revoke: Option<String>,
        /// Skip confirmation in non-interactive mode
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
    /// List Personal Access Tokens or revoke a specific token
    Pats {
        /// Filter by client type (`cli` | `desktop` | `pat`)
        #[arg(long, value_enum)]
        client_type: Option<PatClientTypeFilter>,
        /// PAT ID to revoke
        #[arg(long)]
        revoke: Option<String>,
        /// Skip confirmation in non-interactive mode
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
    /// Issue a short-lived T3 re-authentication token for high-risk admin operations (`POST /api/v2/auth/reauth`)
    Reauth {
        /// Account password (defaults to `XPLAN_REAUTH_PASSWORD` env var)
        #[arg(long, env = "XPLAN_REAUTH_PASSWORD")]
        password: Option<String>,
    },
}

/// Runtime options for `xplan login` (allows injecting poll interval and timeout in tests).
#[derive(Debug, Clone, Copy)]
pub(crate) struct LoginRuntimeOptions {
    pub(crate) poll_interval: Duration,
    pub(crate) max_wait: Duration,
    pub(crate) open_browser: bool,
}

impl LoginRuntimeOptions {
    pub(crate) fn from_args(args: &LoginArgs, globals: &GlobalOpts) -> Self {
        Self {
            poll_interval: DEFAULT_POLL_INTERVAL,
            max_wait: DEFAULT_LOGIN_MAX_WAIT,
            open_browser: !args.no_browser && !globals.machine_mode,
        }
    }
}

/// Executes `xplan login`: requests a 6-digit device code, polls approval, stores secret in OS keyring, and writes non-sensitive `config.toml`.
pub(crate) fn execute_login(
    args: &LoginArgs,
    globals: &GlobalOpts,
    client_config_path: &Path,
    local_server_config_path: &Path,
    secret_store: &dyn SecretStore,
    opts: LoginRuntimeOptions,
) -> Result<(Value, String), CliError> {
    let mut cfg = load_client_config(client_config_path)?;
    let profile_name = cfg
        .effective_profile_name(globals.profile.as_deref())
        .to_string();
    validate_profile_name(&profile_name)?;

    let host = resolve_login_host(
        globals.host.as_deref(),
        cfg.get_profile(&profile_name),
        local_server_config_path,
    );
    let normalized_host = host.trim().trim_end_matches('/').to_string();
    let requested_scopes = if args.admin {
        vec!["read", "write", "admin"]
    } else {
        vec!["read", "write"]
    };

    let public_client =
        RemoteHttpClient::new(&normalized_host, None).with_locale(globals.locale.clone());
    let init_payload = json!({
        "clientType": "cli",
        "deviceName": default_device_name(),
        "requestedScopes": requested_scopes,
    });
    let init_resp =
        public_client.post_json_unauthenticated("/api/v2/auth/device/init", Some(&init_payload))?;

    let connect_token = init_resp
        .get("connectToken")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| CliError::api_error("Server response is missing connectToken"))?;
    let numeric_code = init_resp
        .get("numericCode")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| CliError::api_error("Server response is missing numericCode"))?;
    let verify_raw = init_resp
        .get("verifyPath")
        .and_then(Value::as_str)
        .or_else(|| init_resp.get("verifyUrl").and_then(Value::as_str))
        .unwrap_or("/connect");
    let verify_url = join_verify_url(&normalized_host, verify_raw);

    if !globals.machine_mode {
        print_login_prompt(numeric_code, &verify_url, args.admin);
    }
    if opts.open_browser {
        try_open_browser(&verify_url);
    }

    let approved = poll_device_approval(&public_client, connect_token, opts)?;
    persist_approved_login(
        &mut cfg,
        &profile_name,
        &normalized_host,
        &requested_scopes,
        &approved,
        globals,
        client_config_path,
        secret_store,
    )
}

fn print_login_prompt(numeric_code: &str, verify_url: &str, admin: bool) {
    let mut err_out = io::stderr().lock();
    let _ = writeln!(err_out, "Waiting for XPlanFlow CLI login approval...");
    let _ = writeln!(err_out, "  Approval code : {numeric_code}");
    let _ = writeln!(err_out, "  Approval URL  : {verify_url}");
    if admin {
        let _ = writeln!(
            err_out,
            "  Scopes        : read, write, admin (includes admin privileges)"
        );
    }
    let _ = writeln!(
        err_out,
        "Open the URL above in your browser and enter the 6-digit code to approve this device."
    );
}

fn poll_device_approval(
    public_client: &RemoteHttpClient,
    connect_token: &str,
    opts: LoginRuntimeOptions,
) -> Result<Value, CliError> {
    let deadline = Instant::now() + opts.max_wait;
    let poll_payload = json!({ "connectToken": connect_token });

    loop {
        let poll_resp = public_client
            .post_json_unauthenticated("/api/v2/auth/device/poll", Some(&poll_payload))?;
        let status = poll_resp
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("pending");

        match status {
            "approved" => return Ok(poll_resp),
            "pending" => {
                if Instant::now() >= deadline {
                    return Err(CliError::auth_error("Device login approval timed out")
                        .with_hint("Run `xplan auth login` again to generate a new 6-digit code"));
                }
                std::thread::sleep(opts.poll_interval);
            }
            "expired" => {
                return Err(CliError::auth_error("Device approval code has expired")
                    .with_hint("Run `xplan auth login` again"));
            }
            "denied" | "rejected" => {
                return Err(CliError::auth_error("Device login request was denied"));
            }
            "locked" => {
                return Err(CliError::auth_error(
                    "Device login session was locked after too many invalid code attempts",
                ));
            }
            "consumed" => {
                return Err(CliError::auth_error(
                    "Device login session has already been consumed",
                ));
            }
            other => {
                return Err(CliError::api_error(format!(
                    "Unknown device poll status: {other}"
                )));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn persist_approved_login(
    cfg: &mut crate::client_config::ClientConfig,
    profile_name: &str,
    normalized_host: &str,
    requested_scopes: &[&str],
    approved: &Value,
    globals: &GlobalOpts,
    client_config_path: &Path,
    secret_store: &dyn SecretStore,
) -> Result<(Value, String), CliError> {
    let pat_token = approved
        .get("patToken")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CliError::api_error("Approval response is missing patToken"))?;

    // Step 1: Store in OS keyring first (fail-closed: never write config.toml or fall back to plaintext on error).
    secret_store
        .set(profile_name, pat_token)
        .map_err(SecretStoreError::into_cli_error)?;

    // Step 2: Persist non-sensitive metadata atomically to ~/.config/xplanflow/config.toml.
    let existing = cfg.get_profile(profile_name).cloned();
    let user_val = approved.get("user").cloned();
    let email = user_val
        .as_ref()
        .and_then(|u| u.get("email").and_then(Value::as_str))
        .map(str::to_string);
    let user_id = user_val
        .as_ref()
        .and_then(|u| u.get("id").and_then(Value::as_str))
        .map(str::to_string);
    let display_name = user_val
        .as_ref()
        .and_then(|u| u.get("displayName").and_then(Value::as_str))
        .map(str::to_string);
    let user_locale = user_val
        .as_ref()
        .and_then(|u| u.get("locale").and_then(Value::as_str))
        .map(str::to_string);
    let pat_id = approved
        .get("patId")
        .and_then(Value::as_str)
        .map(str::to_string);
    let scopes: Vec<String> = approved
        .get("scopes")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .filter(|v: &Vec<String>| !v.is_empty())
        .unwrap_or_else(|| requested_scopes.iter().map(|s| (*s).to_string()).collect());
    let token_hint = make_safe_token_hint(pat_token);

    let meta = ProfileMeta {
        api_base_url: normalized_host.to_string(),
        email: email.clone(),
        user_id,
        display_name,
        workspace_id: globals
            .workspace
            .clone()
            .or_else(|| existing.as_ref().and_then(|e| e.workspace_id.clone())),
        plan_id: globals
            .plan
            .clone()
            .or_else(|| existing.as_ref().and_then(|e| e.plan_id.clone())),
        locale: globals
            .locale
            .clone()
            .or(user_locale)
            .or_else(|| existing.as_ref().and_then(|e| e.locale.clone())),
        token_hint: Some(token_hint.clone()),
        pat_id: pat_id.clone(),
        client_type: Some("cli".to_string()),
        scopes: scopes.clone(),
        updated_at: Some(Utc::now().to_rfc3339()),
    };
    cfg.upsert_profile(profile_name.to_string(), meta, true);
    save_client_config(client_config_path, cfg)?;

    let payload = json!({
        "authenticated": true,
        "profile": profile_name,
        "host": normalized_host,
        "clientType": "cli",
        "scopes": scopes,
        "patId": pat_id,
        "tokenHint": token_hint,
        "secretStoreBackend": secret_store.backend_name(),
        "user": user_val,
    });

    let human = format!(
        "Logged in successfully\n  profile : {profile_name}\n  host    : {normalized_host}\n  email   : {}\n  keyring : {}\n  scopes  : {}",
        email.as_deref().unwrap_or("-"),
        secret_store.backend_name(),
        scopes.join(", ")
    );
    Ok((payload, human))
}

/// Executes `xplan logout`: attempts remote PAT revocation, deletes local keyring secret, and removes profile metadata.
pub(crate) fn execute_logout(
    args: &LogoutArgs,
    globals: &GlobalOpts,
    client_config_path: &Path,
    env_pat: Option<&str>,
    secret_store: &dyn SecretStore,
) -> Result<(Value, String), CliError> {
    let mut cfg = load_client_config(client_config_path)?;
    let profile_name = cfg
        .effective_profile_name(globals.profile.as_deref())
        .to_string();
    validate_profile_name(&profile_name)?;

    let profile_meta = cfg.get_profile(&profile_name).cloned();
    let host = globals
        .host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            profile_meta
                .as_ref()
                .map(|m| m.api_base_url.trim().to_string())
                .filter(|s| !s.is_empty())
        });

    let mut remote_revoked = false;
    let mut warning: Option<String> = None;

    if !args.local_only {
        if let Some(ref api_host) = host {
            match resolve_auth_token(env_pat, &profile_name, secret_store) {
                Ok(resolved) => {
                    let client = RemoteHttpClient::new(api_host, Some(resolved.token))
                        .with_locale(globals.locale.clone());
                    let revoke_res = revoke_remote_pat(
                        &client,
                        profile_meta.as_ref().and_then(|m| m.pat_id.as_deref()),
                    );
                    match revoke_res {
                        Ok(revoked) => remote_revoked = revoked,
                        Err(err) => {
                            warning = Some(sanitize_pat(&format!(
                                "Remote PAT revocation failed (continuing local cleanup): {}",
                                err.message
                            )));
                        }
                    }
                }
                Err(err) if err.code == ErrorCode::AuthRequired => {
                    // Local token is already absent; skip remote revocation and clean up local metadata.
                }
                Err(err) => return Err(err),
            }
        }
    }

    secret_store
        .delete(&profile_name)
        .map_err(SecretStoreError::into_cli_error)?;

    let removed_meta = cfg.remove_profile(&profile_name);
    if removed_meta || client_config_path.is_file() {
        save_client_config(client_config_path, &cfg)?;
    }

    let payload = json!({
        "loggedOut": true,
        "profile": profile_name,
        "localOnly": args.local_only,
        "remoteRevoked": remote_revoked,
        "localSecretDeleted": true,
        "profileRemoved": removed_meta,
        "activeProfile": cfg.active_profile,
        "warning": warning,
    });

    let mut human = format!(
        "Logged out (profile={profile_name}, remote_revoked={remote_revoked}, local_secret_deleted=true)"
    );
    if let Some(ref w) = warning {
        let _ = write!(human, "\nwarning: {w}");
    }
    Ok((payload, human))
}

/// Revokes the remote PAT (tries `DELETE /api/v2/auth/pats/{id}` when `pat_id` is known, falling back to `POST /api/v2/auth/logout` on 403/404).
fn revoke_remote_pat(client: &RemoteHttpClient, pat_id: Option<&str>) -> Result<bool, CliError> {
    if let Some(id) = pat_id.map(str::trim).filter(|s| !s.is_empty()) {
        match client.delete_json(&format!("/api/v2/auth/pats/{id}")) {
            Ok(val) => {
                return Ok(val.get("revoked").and_then(Value::as_bool).unwrap_or(true));
            }
            Err(err) if err.code == ErrorCode::Forbidden || err.code == ErrorCode::NotFound => {
                // Default read/write CLI PATs may receive 403 on admin-only `/pats/{id}`;
                // fall back to the self-revocation endpoint `POST /api/v2/auth/logout`.
            }
            Err(err) => return Err(err),
        }
    }

    let resp = client.post_json("/api/v2/auth/logout", Some(&json!({})))?;
    Ok(resp.get("revoked").and_then(Value::as_bool).unwrap_or(true))
}

/// Executes `xplan whoami`: fetches `/api/v2/auth/me` and optional `/api/v2/meta/capabilities`.
pub(crate) fn execute_whoami(
    globals: &GlobalOpts,
    client_config_path: &Path,
    env_pat: Option<&str>,
    secret_store: &dyn SecretStore,
) -> Result<(Value, String), CliError> {
    let rt = ClientRuntime::load(
        globals,
        client_config_path.to_path_buf(),
        env_pat.map(str::to_string),
        secret_store,
    )?;
    let (client, token) = rt.authenticated_client()?;
    let me = client.get_json("/api/v2/auth/me")?;

    let ws_id = rt.resolve_workspace_id();
    let plan_id = rt.resolve_plan_id();
    let cap_path = build_capabilities_path(ws_id.as_deref(), plan_id.as_deref());
    let capabilities = match client.get_json(&cap_path) {
        Ok(val) => Some(val),
        Err(err) if err.code == ErrorCode::NotFound => None,
        Err(err) => return Err(err),
    };

    let lc_all = std::env::var("LC_ALL").ok();
    let lang = std::env::var("LANG").ok();
    let locale = resolve_locale(
        globals.locale.as_deref(),
        rt.active_profile_meta().and_then(|p| p.locale.as_deref()),
        me.get("locale").and_then(Value::as_str),
        lc_all.as_deref(),
        lang.as_deref(),
    )?;

    let host = rt.require_host()?;
    let profile_name = rt.active_profile_name().to_string();
    let payload = json!({
        "profile": profile_name,
        "host": host,
        "tokenSource": token.source.as_str(),
        "workspaceId": ws_id,
        "planId": plan_id,
        "locale": locale,
        "user": me,
        "capabilities": capabilities,
    });

    let email = payload
        .pointer("/user/email")
        .and_then(Value::as_str)
        .unwrap_or("-");
    let display_name = payload
        .pointer("/user/displayName")
        .and_then(Value::as_str)
        .unwrap_or("-");
    let human = format!(
        "XPlanFlow Whoami\n  profile     : {profile_name}\n  host        : {host}\n  tokenSource : {}\n  user        : {display_name} ({email})\n  workspace   : {}\n  plan        : {}\n  locale      : {} ({})",
        token.source.as_str(),
        ws_id.as_deref().unwrap_or("-"),
        plan_id.as_deref().unwrap_or("-"),
        locale.content_locale,
        locale.resolution,
    );
    Ok((payload, human))
}

/// Executes `xplan auth <action>`.
#[allow(dead_code)]
pub(crate) fn execute_auth(
    action: &AuthAction,
    globals: &GlobalOpts,
    client_config_path: &Path,
    env_pat: Option<&str>,
    secret_store: &dyn SecretStore,
) -> Result<(Value, String), CliError> {
    execute_auth_with_server_config(
        action,
        globals,
        client_config_path,
        Path::new("xplanflow.toml"),
        env_pat,
        secret_store,
    )
}

/// Executes `xplan auth <action>` with a local server config path for login host resolution.
pub(crate) fn execute_auth_with_server_config(
    action: &AuthAction,
    globals: &GlobalOpts,
    client_config_path: &Path,
    server_config_path: &Path,
    env_pat: Option<&str>,
    secret_store: &dyn SecretStore,
) -> Result<(Value, String), CliError> {
    match action {
        AuthAction::Login(args) => {
            let opts = LoginRuntimeOptions::from_args(args, globals);
            execute_login(
                args,
                globals,
                client_config_path,
                server_config_path,
                secret_store,
                opts,
            )
        }
        AuthAction::Logout(args) => {
            execute_logout(args, globals, client_config_path, env_pat, secret_store)
        }
        AuthAction::Whoami => execute_whoami(globals, client_config_path, env_pat, secret_store),
        AuthAction::Ls => execute_auth_ls(client_config_path, secret_store),
        AuthAction::Switch { profile } => execute_auth_switch(profile, client_config_path),
        AuthAction::Rm { profile, yes } => {
            execute_auth_rm(profile, *yes, globals, client_config_path, secret_store)
        }
        AuthAction::Status => {
            execute_auth_status(globals, client_config_path, env_pat, secret_store)
        }
        AuthAction::Sessions { revoke, yes } => execute_auth_sessions(
            revoke.as_deref(),
            *yes,
            globals,
            client_config_path,
            env_pat,
            secret_store,
        ),
        AuthAction::Pats {
            client_type,
            revoke,
            yes,
        } => execute_auth_pats(
            *client_type,
            revoke.as_deref(),
            *yes,
            globals,
            client_config_path,
            env_pat,
            secret_store,
        ),
        AuthAction::Reauth { password } => execute_auth_reauth(
            password.as_deref(),
            globals,
            client_config_path,
            env_pat,
            secret_store,
        ),
    }
}

fn execute_auth_ls(
    client_config_path: &Path,
    secret_store: &dyn SecretStore,
) -> Result<(Value, String), CliError> {
    let cfg = load_client_config(client_config_path)?;
    let mut items = Vec::with_capacity(cfg.profiles.len());
    let mut lines = Vec::new();
    lines.push(format!(
        "Auth profiles ({}, active={}):",
        cfg.profiles.len(),
        cfg.active_profile.as_deref().unwrap_or("-")
    ));

    for (name, meta) in &cfg.profiles {
        let is_active = cfg.active_profile.as_deref() == Some(name.as_str());
        let has_secret = match secret_store.get(name) {
            Ok(Some(_)) => Some(true),
            Ok(None) => Some(false),
            Err(_) => None,
        };
        items.push(json!({
            "name": name,
            "active": is_active,
            "apiBaseUrl": meta.api_base_url,
            "email": meta.email,
            "userId": meta.user_id,
            "workspaceId": meta.workspace_id,
            "planId": meta.plan_id,
            "clientType": meta.client_type,
            "scopes": meta.scopes,
            "tokenHint": meta.token_hint,
            "hasSecret": has_secret,
        }));
        let marker = if is_active { "*" } else { " " };
        lines.push(format!(
            "  {marker} {name}  {}  ({})",
            meta.api_base_url,
            meta.email.as_deref().unwrap_or("-")
        ));
    }

    let payload = json!({
        "activeProfile": cfg.active_profile,
        "secretStoreBackend": secret_store.backend_name(),
        "profiles": items,
    });
    Ok((payload, lines.join("\n")))
}

fn execute_auth_switch(
    profile: &str,
    client_config_path: &Path,
) -> Result<(Value, String), CliError> {
    validate_profile_name(profile)?;
    let mut cfg = load_client_config(client_config_path)?;
    if !cfg.profiles.contains_key(profile) {
        return Err(
            CliError::not_found(format!("Profile '{profile}' not found"))
                .with_hint("Run `xplan auth ls` to view configured profiles"),
        );
    }
    cfg.active_profile = Some(profile.to_string());
    save_client_config(client_config_path, &cfg)?;
    let meta = cfg.get_profile(profile);

    let payload = json!({
        "activeProfile": profile,
        "apiBaseUrl": meta.map(|m| m.api_base_url.as_str()),
        "email": meta.and_then(|m| m.email.as_deref()),
    });
    let human = format!("Switched active profile to: {profile}");
    Ok((payload, human))
}

fn execute_auth_rm(
    profile: &str,
    yes: bool,
    globals: &GlobalOpts,
    client_config_path: &Path,
    secret_store: &dyn SecretStore,
) -> Result<(Value, String), CliError> {
    validate_profile_name(profile)?;
    require_confirmation(
        yes,
        globals.is_interactive(),
        &format!("auth rm {profile}"),
        &format!("Confirm removal with `xplan auth rm {profile} --yes`"),
    )?;

    let mut cfg = load_client_config(client_config_path)?;
    let existed_in_config = cfg.remove_profile(profile);
    let existed_in_store = secret_store
        .get(profile)
        .map_err(SecretStoreError::into_cli_error)?
        .is_some();

    if !existed_in_config && !existed_in_store {
        return Err(CliError::not_found(format!(
            "Profile '{profile}' does not exist"
        )));
    }

    secret_store
        .delete(profile)
        .map_err(SecretStoreError::into_cli_error)?;

    if existed_in_config {
        save_client_config(client_config_path, &cfg)?;
    }

    let payload = json!({
        "removed": true,
        "profile": profile,
        "removedFromConfig": existed_in_config,
        "removedFromSecretStore": existed_in_store,
        "activeProfile": cfg.active_profile,
    });
    let human = format!("Removed profile: {profile}");
    Ok((payload, human))
}

fn execute_auth_status(
    globals: &GlobalOpts,
    client_config_path: &Path,
    env_pat: Option<&str>,
    secret_store: &dyn SecretStore,
) -> Result<(Value, String), CliError> {
    let rt = ClientRuntime::load(
        globals,
        client_config_path.to_path_buf(),
        env_pat.map(str::to_string),
        secret_store,
    )?;
    let profile_name = rt.active_profile_name().to_string();
    let host = rt.resolve_host();
    let probe = secret_store.probe();
    let (authenticated, token_source, token_error) = match rt.resolve_token() {
        Ok(tok) => (true, Some(tok.source.as_str()), None),
        Err(err) if err.code == ErrorCode::AuthRequired => (false, None, None),
        Err(err) => (false, None, Some(err.message)),
    };

    let server_auth_status = if let Some(ref api_host) = host {
        let public = RemoteHttpClient::new(api_host, None).with_locale(globals.locale.clone());
        match public.get_json_unauthenticated("/api/v2/auth/status") {
            Ok(v) => Some(json!({ "ok": true, "data": v })),
            Err(err) => Some(json!({
                "ok": false,
                "code": err.code.as_str(),
                "message": err.message,
            })),
        }
    } else {
        None
    };

    let payload = json!({
        "profile": profile_name,
        "configPath": client_config_path.display().to_string(),
        "host": host,
        "authenticated": authenticated,
        "tokenSource": token_source,
        "tokenError": token_error,
        "secretStore": probe,
        "serverAuthStatus": server_auth_status,
    });
    let human = format!(
        "XPlanFlow Auth Status\n  profile       : {profile_name}\n  host          : {}\n  authenticated : {authenticated}\n  tokenSource   : {}\n  secretStore   : {} ({})",
        host.as_deref().unwrap_or("-"),
        token_source.unwrap_or("none"),
        probe.backend,
        probe.status,
    );
    Ok((payload, human))
}

fn execute_auth_sessions(
    revoke_id: Option<&str>,
    yes: bool,
    globals: &GlobalOpts,
    client_config_path: &Path,
    env_pat: Option<&str>,
    secret_store: &dyn SecretStore,
) -> Result<(Value, String), CliError> {
    let rt = ClientRuntime::load(
        globals,
        client_config_path.to_path_buf(),
        env_pat.map(str::to_string),
        secret_store,
    )?;
    let (client, _) = rt.authenticated_client()?;

    if let Some(id) = revoke_id.map(str::trim).filter(|s| !s.is_empty()) {
        require_confirmation(
            yes,
            globals.is_interactive(),
            &format!("auth sessions --revoke {id}"),
            &format!("Confirm revocation with `xplan auth sessions --revoke {id} --yes`"),
        )?;
        let resp = client.delete_json(&format!("/api/v2/auth/sessions/{id}"))?;
        let human = format!("Revoked session: {id}");
        return Ok((resp, human));
    }

    let sessions = client.get_json("/api/v2/auth/sessions")?;
    let count = sessions.as_array().map_or(0, Vec::len);
    let human = format!("Active sessions: {count}");
    Ok((json!({ "sessions": sessions }), human))
}

fn execute_auth_pats(
    client_type: Option<PatClientTypeFilter>,
    revoke_id: Option<&str>,
    yes: bool,
    globals: &GlobalOpts,
    client_config_path: &Path,
    env_pat: Option<&str>,
    secret_store: &dyn SecretStore,
) -> Result<(Value, String), CliError> {
    let rt = ClientRuntime::load(
        globals,
        client_config_path.to_path_buf(),
        env_pat.map(str::to_string),
        secret_store,
    )?;
    let (client, _) = rt.authenticated_client()?;

    if let Some(id) = revoke_id.map(str::trim).filter(|s| !s.is_empty()) {
        require_confirmation(
            yes,
            globals.is_interactive(),
            &format!("auth pats --revoke {id}"),
            &format!("Confirm revocation with `xplan auth pats --revoke {id} --yes`"),
        )?;
        let resp = client.delete_json(&format!("/api/v2/auth/pats/{id}"))?;
        let human = format!("Revoked PAT: {id}");
        return Ok((resp, human));
    }

    let endpoint = match client_type {
        Some(filter) => format!("/api/v2/auth/pats?clientType={}", filter.as_str()),
        None => "/api/v2/auth/pats".to_string(),
    };
    let pat_list = client.get_json(&endpoint)?;
    let count = pat_list.as_array().map_or(0, Vec::len);
    let human = format!("Issued PATs: {count}");
    Ok((json!({ "pats": pat_list }), human))
}

fn execute_auth_reauth(
    password: Option<&str>,
    globals: &GlobalOpts,
    client_config_path: &Path,
    env_pat: Option<&str>,
    secret_store: &dyn SecretStore,
) -> Result<(Value, String), CliError> {
    let env_pw = env_var_with_fallback("XPLAN_REAUTH_PASSWORD", "XPLANNER_REAUTH_PASSWORD");
    let pw = password
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| env_pw.as_deref().map(str::trim).filter(|s| !s.is_empty()))
        .ok_or_else(|| {
            CliError::validation_failed(
                "--password or the XPLAN_REAUTH_PASSWORD environment variable is required for re-authentication",
            )
        })?;

    let rt = ClientRuntime::load(
        globals,
        client_config_path.to_path_buf(),
        env_pat.map(str::to_string),
        secret_store,
    )?;
    let (client, _) = rt.authenticated_client()?;
    let resp = client.post_json("/api/v2/auth/reauth", Some(&json!({ "password": pw })))?;
    let expires = resp.get("expiresAt").and_then(Value::as_str).unwrap_or("-");
    let human = format!("Issued T3 re-authentication token (expiresAt={expires})");
    Ok((resp, human))
}

/// Runs unified remote and local `xplan doctor` checks (preserving FA-02 compatibility).
pub(crate) fn execute_doctor(
    globals: &GlobalOpts,
    client_config_path: &Path,
    server_config_path: &Path,
    server_cfg: &AppConfig,
    env_pat: Option<&str>,
    secret_store: &dyn SecretStore,
) -> Result<(Value, String), CliError> {
    let rt = ClientRuntime::load(
        globals,
        client_config_path.to_path_buf(),
        env_pat.map(str::to_string),
        secret_store,
    )?;
    let profile_name = rt.active_profile_name().to_string();
    let probe = secret_store.probe();
    let remote_host = rt.resolve_host();
    let token_res = rt.resolve_token();
    let token_source_str = match &token_res {
        Ok(t) => t.source.as_str(),
        Err(_) => "none",
    };

    let mut lines = Vec::new();
    lines.push("XPlanFlow Doctor".to_string());
    lines.push(format!(
        "  client config    : {} ({})",
        client_config_path.display(),
        if client_config_path.is_file() {
            "found"
        } else {
            "not_configured"
        }
    ));
    lines.push(format!("  active profile   : {profile_name}"));
    lines.push(format!(
        "  secret store     : {} ({})",
        probe.backend, probe.status
    ));
    lines.push(format!("  token source     : {token_source_str}"));

    // 1) Remote API probe (when a remote host is configured)
    let remote_section = remote_host.as_deref().map(|host| {
        probe_remote_doctor(
            host,
            globals.locale.as_deref(),
            token_res.as_ref().ok().map(|t| t.token.as_str()),
            rt.resolve_workspace_id().as_deref(),
            rt.resolve_plan_id().as_deref(),
            &mut lines,
        )
    });

    // 2) Local server probe (when xplanflow.toml/xplanner.toml exists, -c is passed, or no remote host is configured;
    //    never misidentify the client config.toml on Linux XDG paths as a server config)
    let has_server_config = server_config_path.is_file()
        && (globals.config.is_some()
            || server_config_path != client_config_path
            || is_legacy_server_config_file(server_config_path));
    let should_check_local = has_server_config || globals.config.is_some() || remote_host.is_none();

    let local_section = if should_check_local {
        let local_report = inspect_local_server(server_config_path, server_cfg)?;
        append_local_doctor_lines(&mut lines, server_config_path, server_cfg, &local_report);
        Some(local_report)
    } else {
        None
    };

    let payload = json!({
        "client": {
            "configPath": client_config_path.display().to_string(),
            "configExists": client_config_path.is_file(),
            "activeProfile": profile_name,
            "profileCount": rt.config.profiles.len(),
            "tokenSource": token_source_str,
            "secretStore": probe,
        },
        "remote": remote_section,
        "localServer": local_section,
    });
    Ok((payload, lines.join("\n")))
}

fn probe_remote_doctor(
    host: &str,
    locale: Option<&str>,
    token: Option<&str>,
    workspace_id: Option<&str>,
    plan_id: Option<&str>,
    lines: &mut Vec<String>,
) -> Value {
    let public = RemoteHttpClient::new(host, None).with_locale(locale.map(str::to_string));
    let health = match public.get_json_unauthenticated("/api/v2/health") {
        Ok(v) => json!({ "ok": true, "data": v }),
        Err(err) => json!({ "ok": false, "code": err.code.as_str(), "message": err.message }),
    };
    let system_info = match public.get_json_unauthenticated("/api/v2/system/info") {
        Ok(v) => json!({ "ok": true, "data": v }),
        Err(err) => json!({ "ok": false, "code": err.code.as_str(), "message": err.message }),
    };
    let capabilities = token.map(|raw_token| {
        let authed = RemoteHttpClient::new(host, Some(raw_token.to_string()))
            .with_locale(locale.map(str::to_string));
        let cap_path = build_capabilities_path(workspace_id, plan_id);
        match authed.get_json(&cap_path) {
            Ok(v) => json!({ "ok": true, "data": v }),
            Err(err) => json!({
                "ok": false,
                "code": err.code.as_str(),
                "message": err.message,
            }),
        }
    });

    lines.push(format!("  remote host      : {host}"));
    lines.push(format!(
        "  remote health    : {}",
        if health["ok"] == true { "ok" } else { "FAILED" }
    ));
    lines.push(format!(
        "  remote sys info  : {}",
        if system_info["ok"] == true {
            "ok"
        } else {
            "FAILED"
        }
    ));
    if let Some(ref cap) = capabilities {
        lines.push(format!(
            "  remote caps      : {}",
            if cap["ok"] == true {
                "ok"
            } else {
                "unavailable"
            }
        ));
    }

    json!({
        "host": host,
        "health": health,
        "systemInfo": system_info,
        "capabilities": capabilities,
    })
}

fn append_local_doctor_lines(
    lines: &mut Vec<String>,
    server_config_path: &Path,
    server_cfg: &AppConfig,
    local_report: &Value,
) {
    lines.push(format!(
        "  config path      : {} ({})",
        server_config_path.display(),
        if server_config_path.is_file() {
            "found"
        } else {
            "default"
        }
    ));
    lines.push(format!(
        "  db driver        : {:?}",
        server_cfg.database.driver
    ));
    lines.push(format!(
        "  sqlite path      : {}",
        server_cfg.database.sqlite.path.display()
    ));
    lines.push(format!(
        "  storage provider : {}",
        server_cfg.storage.provider.as_str()
    ));
    lines.push(format!(
        "  db integrity     : {}",
        if local_report["dbIntegrityOk"] == true {
            "ok"
        } else {
            "FAILED"
        }
    ));
    lines.push(format!(
        "  daemon status    : {}",
        local_report["daemonStatus"].as_str().unwrap_or("stopped")
    ));
}

fn inspect_local_server(config_path: &Path, cfg: &AppConfig) -> Result<Value, CliError> {
    let svc = AppService::from_config(cfg.clone()).map_err(|err| {
        CliError::config_error(format!("Failed to initialize local service: {err}"))
    })?;
    svc.storage()
        .ping()
        .map_err(|err| CliError::config_error(format!("Failed to connect to local DB: {err}")))?;
    let integrity = svc
        .storage()
        .integrity_check()
        .map_err(|err| CliError::config_error(format!("Local DB integrity check failed: {err}")))?;

    let storage_detail = match cfg.storage.provider {
        StorageProvider::Local => json!({
            "provider": "local",
            "rootDir": cfg.storage.local.root_dir.display().to_string(),
            "writable": true,
        }),
        StorageProvider::S3 => {
            let has_access_key = cfg.storage.s3.access_key_id.is_some()
                || std::env::var(&cfg.storage.s3.access_key_env).is_ok();
            let has_secret_key = cfg.storage.s3.secret_access_key.is_some()
                || std::env::var(&cfg.storage.s3.secret_key_env).is_ok();
            json!({
                "provider": "s3",
                "bucket": cfg.storage.s3.bucket,
                "region": cfg.storage.s3.region,
                "hasAccessKey": has_access_key,
                "hasSecretKey": has_secret_key,
            })
        }
    };

    let running_pid = daemon::running_pid(&cfg.runtime.pid_file)
        .map_err(|err| CliError::config_error(format!("Failed to query daemon status: {err}")))?;
    let daemon_status = running_pid.map_or_else(
        || "stopped".to_string(),
        |pid| format!("running (pid={pid})"),
    );

    Ok(json!({
        "configPath": config_path.display().to_string(),
        "configFound": config_path.is_file(),
        "dbDriver": format!("{:?}", cfg.database.driver),
        "sqlitePath": cfg.database.sqlite.path.display().to_string(),
        "dbIntegrityOk": integrity.ok,
        "storage": storage_detail,
        "daemonPid": running_pid,
        "daemonStatus": daemon_status,
    }))
}

/// Official default `XPlanFlow` cloud app host used by `xplan login` when `--host`,
/// `XPLAN_API_URL`, active profile host, and local server config are all unset.
pub(crate) const DEFAULT_CLOUD_HOST: &str = "https://app.xplanflow.com";

fn resolve_login_host(
    explicit_host: Option<&str>,
    existing_profile: Option<&ProfileMeta>,
    local_server_config_path: &Path,
) -> String {
    if let Some(h) = explicit_host.map(str::trim).filter(|s| !s.is_empty()) {
        return h.to_string();
    }
    if let Some(meta) = existing_profile {
        let trimmed = meta.api_base_url.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if is_legacy_server_config_file(local_server_config_path) {
        if let Ok(app_cfg) = AppConfig::load_from_path(local_server_config_path) {
            let url = app_cfg.server.public_base_url.trim();
            if !url.is_empty() {
                return url.to_string();
            }
        }
    }
    DEFAULT_CLOUD_HOST.to_string()
}

fn join_verify_url(base_host: &str, verify_raw: &str) -> String {
    let trimmed = verify_raw.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else if trimmed.starts_with('/') {
        format!("{}{trimmed}", base_host.trim_end_matches('/'))
    } else {
        format!("{}/{trimmed}", base_host.trim_end_matches('/'))
    }
}

fn default_device_name() -> String {
    let host = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "xplan-cli".to_string());
    format!(
        "{host} ({}-{})",
        std::env::consts::OS,
        std::env::consts::ARCH
    )
}

fn try_open_browser(url: &str) {
    #[cfg(target_os = "macos")]
    {
        let _ = ProcessCommand::new("open").arg(url).spawn();
    }
    #[cfg(target_os = "linux")]
    {
        let _ = ProcessCommand::new("xdg-open").arg(url).spawn();
    }
    #[cfg(target_os = "windows")]
    {
        let _ = ProcessCommand::new("cmd")
            .args(["/C", "start", "", url])
            .spawn();
    }
}

fn build_capabilities_path(workspace_id: Option<&str>, plan_id: Option<&str>) -> String {
    let mut query_parts = Vec::new();
    if let Some(ws) = workspace_id.map(str::trim).filter(|s| !s.is_empty()) {
        query_parts.push(format!("workspaceId={ws}"));
    }
    if let Some(plan) = plan_id.map(str::trim).filter(|s| !s.is_empty()) {
        query_parts.push(format!("planId={plan}"));
    }
    if query_parts.is_empty() {
        "/api/v2/meta/capabilities".to_string()
    } else {
        format!("/api/v2/meta/capabilities?{}", query_parts.join("&"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::routing::{delete, get, post};
    use axum::{Json, Router};
    use tempfile::tempdir;

    use crate::secret_store::{FailingSecretStore, InMemorySecretStore};

    fn test_globals(host: Option<String>, profile: Option<String>) -> GlobalOpts {
        GlobalOpts {
            json: true,
            quiet: true,
            profile,
            workspace: None,
            plan: None,
            locale: None,
            host,
            host_from_cli: true,
            client_op_id: None,
            config: None,
            log_level: None,
            machine_mode: true,
        }
    }

    async fn spawn_mock_server(app: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await;
        assert!(listener.is_ok());
        if let Ok(listener) = listener {
            let addr = listener.local_addr().ok();
            assert!(addr.is_some());
            if let Some(addr) = addr {
                tokio::spawn(async move {
                    let _ = axum::serve(listener, app).await;
                });
                return format!("http://{addr}");
            }
        }
        String::new()
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn login_poll_whoami_profile_switch_and_logout_e2e_with_inv_cli_01() {
        #[derive(Clone, Default)]
        struct MockState {
            poll_count: Arc<AtomicUsize>,
            logout_called: Arc<AtomicUsize>,
            pat_delete_called: Arc<AtomicUsize>,
            last_client_type: Arc<std::sync::Mutex<String>>,
        }

        let state = MockState::default();
        let state_check = state.clone();

        let app = Router::new()
            .route(
                "/api/v2/auth/device/init",
                post(
                    |State(st): State<MockState>, Json(body): Json<Value>| async move {
                        if let Ok(mut guard) = st.last_client_type.lock() {
                            *guard = body["clientType"].as_str().unwrap_or("").to_string();
                        }
                        (
                            StatusCode::CREATED,
                            Json(json!({
                                "deviceId": "dev-01",
                                "connectToken": "xp_dc_test_token",
                                "numericCode": "482917",
                                "verifyPath": "/connect?t=xp_dc_test_token&client=cli",
                                "expiresAt": "2099-01-01T00:00:00Z"
                            })),
                        )
                    },
                ),
            )
            .route(
                "/api/v2/auth/device/poll",
                post(
                    |State(st): State<MockState>, Json(_body): Json<Value>| async move {
                        let n = st.poll_count.fetch_add(1, Ordering::SeqCst);
                        if n == 0 {
                            Json(json!({ "status": "pending" }))
                        } else {
                            Json(json!({
                                "status": "approved",
                                "patToken": "xp_pat_SuperSecretLiveToken12345",
                                "patId": "pat-01",
                                "scopes": ["read", "write"],
                                "user": {
                                    "id": "user-01",
                                    "email": "pm@corp.example",
                                    "displayName": "PM User",
                                    "locale": "ko"
                                }
                            }))
                        }
                    },
                ),
            )
            .route(
                "/api/v2/auth/me",
                get(|| async {
                    Json(json!({
                        "id": "user-01",
                        "email": "pm@corp.example",
                        "displayName": "PM User",
                        "locale": "en"
                    }))
                }),
            )
            .route(
                "/api/v2/meta/capabilities",
                get(|| async {
                    Json(json!({
                        "serverVersion": "0.3.0",
                        "apiVersion": "v2",
                        "embedsFrontendDist": false
                    }))
                }),
            )
            .route(
                "/api/v2/auth/pats/{id}",
                delete(|State(st): State<MockState>| async move {
                    st.pat_delete_called.fetch_add(1, Ordering::SeqCst);
                    // Simulate default CLI PAT lacking admin scope -> triggers fallback to /auth/logout
                    (
                        StatusCode::FORBIDDEN,
                        Json(json!({ "code": "forbidden", "message": "admin scope required" })),
                    )
                }),
            )
            .route(
                "/api/v2/auth/logout",
                post(|State(st): State<MockState>| async move {
                    st.logout_called.fetch_add(1, Ordering::SeqCst);
                    Json(json!({ "revoked": true }))
                }),
            )
            .route(
                "/api/v2/health",
                get(|| async { Json(json!({ "status": "ok" })) }),
            )
            .route(
                "/api/v2/system/info",
                get(|| async { Json(json!({ "embedsFrontendDist": false })) }),
            )
            .with_state(state);

        let base_url = spawn_mock_server(app).await;
        let result = tokio::task::spawn_blocking(move || {
            let dir = tempdir().ok();
            assert!(dir.is_some());
            if let Some(dir) = dir {
                let cfg_path = dir.path().join("config.toml");
                let server_cfg_path = dir.path().join("xplanflow.toml");
                let store = InMemorySecretStore::new();

                // 1) Login into profile "work"
                let login_globals = test_globals(Some(base_url.clone()), Some("work".to_string()));
                let login_res = execute_login(
                    &LoginArgs {
                        no_browser: true,
                        admin: false,
                    },
                    &login_globals,
                    &cfg_path,
                    &server_cfg_path,
                    &store,
                    LoginRuntimeOptions {
                        poll_interval: Duration::from_millis(5),
                        max_wait: Duration::from_secs(5),
                        open_browser: false,
                    },
                );
                assert!(login_res.is_ok());
                if let Ok((payload, _)) = login_res {
                    let serialized = serde_json::to_string(&payload).unwrap_or_default();
                    // INV-CLI-01: raw PAT never returned in stdout payload
                    assert!(!serialized.contains("SuperSecretLiveToken12345"));
                    assert!(!serialized.contains("xp_pat_"));
                    assert_eq!(payload["profile"], "work");
                    assert_eq!(payload["clientType"], "cli");
                }

                // Verify server received clientType == "cli" and polled twice
                assert_eq!(
                    state_check
                        .last_client_type
                        .lock()
                        .map(|g| g.clone())
                        .unwrap_or_default(),
                    "cli"
                );
                assert!(state_check.poll_count.load(Ordering::SeqCst) >= 2);

                // INV-CLI-01: config.toml on disk has ZERO xp_pat_ bytes
                let disk_toml = fs::read_to_string(&cfg_path).unwrap_or_default();
                assert!(!disk_toml.contains("xp_pat_"));
                assert!(!disk_toml.contains("SuperSecretLiveToken12345"));
                assert!(disk_toml.contains("active_profile = \"work\""));

                // SecretStore actually holds the token under profile "work"
                assert_eq!(
                    store.get("work").ok().flatten().as_deref(),
                    Some("xp_pat_SuperSecretLiveToken12345")
                );

                // 2) Whoami uses stored profile & keyring
                let whoami_globals = test_globals(None, None);
                let whoami_res = execute_whoami(&whoami_globals, &cfg_path, None, &store);
                assert!(whoami_res.is_ok());
                if let Ok((payload, _)) = whoami_res {
                    assert_eq!(payload["profile"], "work");
                    assert_eq!(payload["tokenSource"], "secret_store");
                    assert_eq!(payload["user"]["email"], "pm@corp.example");
                    assert_eq!(payload["capabilities"]["embedsFrontendDist"], false);
                }

                // 3) Doctor inspects remote health + system/info + capabilities + secretStore
                let doc_res = execute_doctor(
                    &whoami_globals,
                    &cfg_path,
                    &server_cfg_path,
                    &AppConfig::default(),
                    None,
                    &store,
                );
                assert!(doc_res.is_ok());
                if let Ok((payload, _)) = doc_res {
                    assert_eq!(payload["remote"]["health"]["ok"], true);
                    assert_eq!(
                        payload["remote"]["systemInfo"]["data"]["embedsFrontendDist"],
                        false
                    );
                    assert_eq!(payload["remote"]["capabilities"]["ok"], true);
                    assert_eq!(payload["client"]["secretStore"]["available"], true);
                }

                // 4) auth ls & auth switch
                let ls_res =
                    execute_auth(&AuthAction::Ls, &whoami_globals, &cfg_path, None, &store);
                assert!(ls_res.is_ok());
                let switch_missing = execute_auth(
                    &AuthAction::Switch {
                        profile: "nonexistent".to_string(),
                    },
                    &whoami_globals,
                    &cfg_path,
                    None,
                    &store,
                );
                assert_eq!(
                    switch_missing.err().map(|e| e.code),
                    Some(ErrorCode::NotFound)
                );

                // 5) auth rm without --yes in non-interactive mode fails with confirmation_required
                let rm_blocked = execute_auth(
                    &AuthAction::Rm {
                        profile: "work".to_string(),
                        yes: false,
                    },
                    &whoami_globals,
                    &cfg_path,
                    None,
                    &store,
                );
                assert_eq!(
                    rm_blocked.err().map(|e| e.code),
                    Some(ErrorCode::ConfirmationRequired)
                );

                // 6) Logout revokes via fallback /auth/logout, deletes secret & config profile
                let logout_res = execute_logout(
                    &LogoutArgs { local_only: false },
                    &whoami_globals,
                    &cfg_path,
                    None,
                    &store,
                );
                assert!(logout_res.is_ok());
                if let Ok((payload, _)) = logout_res {
                    assert_eq!(payload["remoteRevoked"], true);
                    assert_eq!(payload["localSecretDeleted"], true);
                    assert_eq!(payload["profileRemoved"], true);
                }
                assert_eq!(state_check.pat_delete_called.load(Ordering::SeqCst), 1);
                assert_eq!(state_check.logout_called.load(Ordering::SeqCst), 1);
                assert_eq!(store.get("work").ok().flatten(), None);
            }
        })
        .await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn login_fail_closed_on_keyring_failure_writes_zero_files() {
        let app = Router::new()
            .route(
                "/api/v2/auth/device/init",
                post(|| async {
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "deviceId": "dev-02",
                            "connectToken": "xp_dc_fc",
                            "numericCode": "111222",
                            "verifyPath": "/connect?t=xp_dc_fc&client=cli",
                            "expiresAt": "2099-01-01T00:00:00Z"
                        })),
                    )
                }),
            )
            .route(
                "/api/v2/auth/device/poll",
                post(|| async {
                    Json(json!({
                        "status": "approved",
                        "patToken": "xp_pat_MustNeverHitDisk999",
                        "patId": "pat-02",
                        "scopes": ["read", "write"]
                    }))
                }),
            );

        let base_url = spawn_mock_server(app).await;
        let result = tokio::task::spawn_blocking(move || {
            let dir = tempdir().ok();
            assert!(dir.is_some());
            if let Some(dir) = dir {
                let cfg_path = dir.path().join("config.toml");
                let server_cfg_path = dir.path().join("xplanflow.toml");
                let failing_store = FailingSecretStore::new("Headless DBus not running");
                let globals = test_globals(Some(base_url), Some("default".to_string()));

                let res = execute_login(
                    &LoginArgs {
                        no_browser: true,
                        admin: false,
                    },
                    &globals,
                    &cfg_path,
                    &server_cfg_path,
                    &failing_store,
                    LoginRuntimeOptions {
                        poll_interval: Duration::from_millis(5),
                        max_wait: Duration::from_secs(5),
                        open_browser: false,
                    },
                );
                assert_eq!(
                    res.as_ref().err().map(|e| e.code),
                    Some(ErrorCode::SecretStoreError)
                );
                if let Err(err) = res {
                    assert!(!err.message.contains("MustNeverHitDisk999"));
                    assert!(err.hint.as_deref().is_some_and(|h| h.contains("XPLAN_PAT")));
                }
                // Fail-closed: config.toml was NEVER created and zero plaintext files exist
                assert!(!cfg_path.exists());
            }
        })
        .await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn auth_profiles_switch_rm_sessions_pats_and_reauth() {
        let app = Router::new()
            .route(
                "/api/v2/auth/status",
                get(|| async { Json(json!({ "initialized": true })) }),
            )
            .route(
                "/api/v2/auth/sessions",
                get(|| async { Json(json!([{ "id": "sess-1", "isCurrent": true }])) }),
            )
            .route(
                "/api/v2/auth/pats",
                get(|| async {
                    Json(json!([{ "id": "pat-cli-1", "clientType": "cli", "name": "work-cli" }]))
                }),
            )
            .route(
                "/api/v2/auth/reauth",
                post(|| async {
                    Json(json!({ "reauthToken": "rt-123", "expiresAt": "2099-01-01T00:05:00Z" }))
                }),
            );

        let base_url = spawn_mock_server(app).await;
        let result = tokio::task::spawn_blocking(move || {
            let dir = tempdir().ok();
            assert!(dir.is_some());
            if let Some(dir) = dir {
                let cfg_path = dir.path().join("config.toml");
                let store = InMemorySecretStore::new();
                let mut cfg = crate::client_config::ClientConfig::default();
                cfg.upsert_profile(
                    "default".to_string(),
                    ProfileMeta {
                        api_base_url: base_url.clone(),
                        email: Some("a@example.com".to_string()),
                        ..ProfileMeta::default()
                    },
                    true,
                );
                cfg.upsert_profile(
                    "staging".to_string(),
                    ProfileMeta {
                        api_base_url: base_url.clone(),
                        email: Some("b@example.com".to_string()),
                        ..ProfileMeta::default()
                    },
                    false,
                );
                assert!(save_client_config(&cfg_path, &cfg).is_ok());
                assert!(store.set("default", "xp_pat_default_tok").is_ok());
                assert!(store.set("staging", "xp_pat_staging_tok").is_ok());

                let globals = test_globals(None, None);
                // Switch active profile to staging
                let sw = execute_auth(
                    &AuthAction::Switch {
                        profile: "staging".to_string(),
                    },
                    &globals,
                    &cfg_path,
                    None,
                    &store,
                );
                assert!(sw.is_ok());
                assert_eq!(
                    load_client_config(&cfg_path)
                        .ok()
                        .and_then(|c| c.active_profile),
                    Some("staging".to_string())
                );

                // auth status, sessions, pats, reauth
                let st = execute_auth(&AuthAction::Status, &globals, &cfg_path, None, &store);
                assert!(st.is_ok());
                if let Ok((v, _)) = st {
                    assert_eq!(v["profile"], "staging");
                    assert_eq!(v["authenticated"], true);
                    assert_eq!(v["serverAuthStatus"]["ok"], true);
                }

                let sess = execute_auth(
                    &AuthAction::Sessions {
                        revoke: None,
                        yes: false,
                    },
                    &globals,
                    &cfg_path,
                    None,
                    &store,
                );
                assert!(sess.is_ok());

                let pats = execute_auth(
                    &AuthAction::Pats {
                        client_type: Some(PatClientTypeFilter::Cli),
                        revoke: None,
                        yes: false,
                    },
                    &globals,
                    &cfg_path,
                    None,
                    &store,
                );
                assert!(pats.is_ok());

                let reauth = execute_auth(
                    &AuthAction::Reauth {
                        password: Some("my-secret".to_string()),
                    },
                    &globals,
                    &cfg_path,
                    None,
                    &store,
                );
                assert!(reauth.is_ok());
                if let Ok((v, _)) = reauth {
                    assert_eq!(v["reauthToken"], "rt-123");
                }

                // auth rm --yes deletes staging secret & shifts active profile
                let rm = execute_auth(
                    &AuthAction::Rm {
                        profile: "staging".to_string(),
                        yes: true,
                    },
                    &globals,
                    &cfg_path,
                    None,
                    &store,
                );
                assert!(rm.is_ok());
                assert_eq!(store.get("staging").ok().flatten(), None);
                assert_eq!(
                    load_client_config(&cfg_path)
                        .ok()
                        .and_then(|c| c.active_profile),
                    Some("default".to_string())
                );
            }
        })
        .await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn linux_xdg_client_config_does_not_collide_with_doctor_or_login_host() {
        let app = Router::new()
            .route(
                "/api/v2/health",
                get(|| async { Json(json!({ "status": "ok" })) }),
            )
            .route(
                "/api/v2/system/info",
                get(|| async { Json(json!({ "embedsFrontendDist": false })) }),
            );
        let base_url = spawn_mock_server(app).await;

        let result = tokio::task::spawn_blocking(move || {
            let dir = tempdir().ok();
            assert!(dir.is_some());
            if let Some(dir) = dir {
                let xdg_config = dir.path().join("xplanflow").join("config.toml");
                let store = InMemorySecretStore::new();
                let mut cfg = crate::client_config::ClientConfig::default();
                cfg.upsert_profile(
                    "work".to_string(),
                    ProfileMeta {
                        api_base_url: base_url.clone(),
                        email: Some("pm@example.com".to_string()),
                        ..ProfileMeta::default()
                    },
                    true,
                );
                assert!(save_client_config(&xdg_config, &cfg).is_ok());

                // 1) resolve_login_host must NOT treat client config.toml as a local server config;
                //    instead it falls back cleanly to DEFAULT_CLOUD_HOST (https://app.xplanflow.com).
                let resolved_host = resolve_login_host(None, None, &xdg_config);
                assert_eq!(resolved_host, DEFAULT_CLOUD_HOST);

                // 2) execute_doctor with same XDG config path must NOT trigger inspect_local_server
                //    or create a local SQLite DB file.
                let sqlite_probe_path = dir.path().join("should_not_be_created.db");
                let mut app_cfg = AppConfig::default();
                app_cfg.database.sqlite.path.clone_from(&sqlite_probe_path);
                let globals = test_globals(None, None);

                let doc_res =
                    execute_doctor(&globals, &xdg_config, &xdg_config, &app_cfg, None, &store);
                assert!(doc_res.is_ok());
                if let Ok((payload, _)) = doc_res {
                    assert_eq!(payload["remote"]["health"]["ok"], true);
                    assert!(payload["localServer"].is_null());
                }
                assert!(!sqlite_probe_path.exists());
            }
        })
        .await;
        assert!(result.is_ok());
    }
}
