//! Full-stack live-server E2E test suite for `XPlanFlow` CLI v0.3.0 (`BL-CLI-019`).
//!
//! Spawns a real `xplanner_api::build_router(service)` on `127.0.0.1:0` backed by
//! a temporary SQLite database and local blob store, then executes the real compiled
//! `xplan` binary (`env!("CARGO_BIN_EXE_xplan")`) with isolated temp `HOME`
//! and `XDG_CONFIG_HOME` directories.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use rand::RngCore;
use rusqlite::Connection;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;
use xplanner_service::{AppConfig, AppService};

const S4_FORBIDDEN_KEYS: &[&str] = &[
    "financialSummary",
    "totalBudget",
    "targetLaborCost",
    "targetSolutionCost",
    "targetExpenseCost",
    "contingencyCost",
    "costActuals",
    "taskActualCosts",
    "unitCost",
    "totalCost",
    "monthlyRate",
    "dailyRate",
    "billingRate",
    "defaultMonthlyRate",
    "defaultDailyRate",
];

type TestResult<T = ()> = Result<T, String>;

fn check(cond: bool, msg: impl Into<String>) -> TestResult {
    if cond {
        Ok(())
    } else {
        Err(msg.into())
    }
}

fn check_eq<T: PartialEq + std::fmt::Debug>(left: &T, right: &T, label: &str) -> TestResult {
    if left == right {
        Ok(())
    } else {
        Err(format!("{label}: left={left:?} != right={right:?}"))
    }
}

fn contains_hangul(text: &str) -> bool {
    text.chars().any(|c| {
        ('\u{AC00}'..='\u{D7A3}').contains(&c)
            || ('\u{3130}'..='\u{318F}').contains(&c)
            || ('\u{1100}'..='\u{11FF}').contains(&c)
            || ('\u{A960}'..='\u{A97F}').contains(&c)
            || ('\u{D7B0}'..='\u{D7FF}').contains(&c)
    })
}

fn assert_no_hangul(label: &str, text: &str) -> TestResult {
    check(
        !contains_hangul(text),
        format!("INV-CLI-EN violation in {label}: unexpected Hangul in output: {text}"),
    )
}

struct CliRun {
    code: i32,
    stdout: String,
    stderr: String,
}

impl CliRun {
    fn json_stdout(&self) -> TestResult<Value> {
        serde_json::from_str(&self.stdout).map_err(|err| {
            format!(
                "stdout is not valid JSON ({err}): stdout={:?}, stderr={:?}",
                self.stdout, self.stderr
            )
        })
    }

    fn json_stderr(&self) -> TestResult<Value> {
        serde_json::from_str(&self.stderr).map_err(|err| {
            format!(
                "stderr is not valid JSON ({err}): stdout={:?}, stderr={:?}",
                self.stdout, self.stderr
            )
        })
    }

    fn require_ok(&self, context: &str) -> TestResult<Value> {
        check(
            self.code == 0,
            format!(
                "{context}: expected exit 0, got {}: stdout={:?}, stderr={:?}",
                self.code, self.stdout, self.stderr
            ),
        )?;
        check(
            self.stderr.trim().is_empty(),
            format!(
                "{context}: expected empty stderr on exit 0, got stderr={:?}",
                self.stderr
            ),
        )?;
        self.json_stdout()
    }

    fn require_err_code(&self, expected_code: &str, context: &str) -> TestResult<Value> {
        check(
            self.code == 1,
            format!(
                "{context}: expected exit 1, got {}: stdout={:?}, stderr={:?}",
                self.code, self.stdout, self.stderr
            ),
        )?;
        check(
            self.stdout.trim().is_empty(),
            format!(
                "{context}: expected empty stdout on exit 1, got stdout={:?}",
                self.stdout
            ),
        )?;
        let err_json = self.json_stderr()?;
        let actual_code = err_json
            .pointer("/error/code")
            .and_then(Value::as_str)
            .unwrap_or("");
        check_eq(
            &actual_code,
            &expected_code,
            &format!("{context} error.code"),
        )?;
        Ok(err_json)
    }
}

struct LiveHarness {
    _tmp: TempDir,
    base_url: String,
    db_path: PathBuf,
    home_dir: PathBuf,
    xdg_config_dir: PathBuf,
}

impl LiveHarness {
    async fn spawn() -> TestResult<Self> {
        let tmp = tempfile::tempdir().map_err(|e| format!("tempdir failed: {e}"))?;
        let root = tmp.path();
        let server_dir = root.join("server");
        let home_dir = root.join("home");
        let xdg_config_dir = root.join("xdg_config");
        let secrets_dir = server_dir.join("secrets");

        fs::create_dir_all(&server_dir).map_err(|e| format!("create server_dir: {e}"))?;
        fs::create_dir_all(&home_dir).map_err(|e| format!("create home_dir: {e}"))?;
        fs::create_dir_all(&xdg_config_dir).map_err(|e| format!("create xdg_config_dir: {e}"))?;
        fs::create_dir_all(&secrets_dir).map_err(|e| format!("create secrets_dir: {e}"))?;

        let mut jwt_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut jwt_bytes);
        let jwt_secret_file = secrets_dir.join("jwt.key");
        fs::write(&jwt_secret_file, hex::encode(jwt_bytes))
            .map_err(|e| format!("write jwt secret: {e}"))?;

        let db_path = server_dir.join("xplanflow.db");
        let mut cfg = AppConfig::default();
        cfg.database.sqlite.path.clone_from(&db_path);
        cfg.database.sqlite.backup_dir = server_dir.join("backups");
        cfg.storage.local.root_dir = server_dir.join("uploads");
        cfg.runtime.data_dir.clone_from(&server_dir);
        cfg.runtime.pid_file = server_dir.join("xplanflow.pid");
        cfg.runtime.log_dir = server_dir.join("logs");
        cfg.auth.jwt_secret_file = jwt_secret_file;

        let service = AppService::from_config(cfg)
            .map_err(|e| format!("AppService::from_config failed: {e}"))?;
        service
            .storage()
            .migrate()
            .map_err(|e| format!("storage.migrate failed: {e}"))?;

        let router = xplanner_api::build_router(service);
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind 127.0.0.1:0 failed: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("local_addr failed: {e}"))?;

        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        Ok(Self {
            _tmp: tmp,
            base_url: format!("http://{addr}"),
            db_path,
            home_dir,
            xdg_config_dir,
        })
    }

    async fn run_cli(&self, args: &[&str], pat: Option<&str>) -> TestResult<CliRun> {
        let owned_args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let pat_owned = pat.map(str::to_string);
        let base_url = self.base_url.clone();
        let home_dir = self.home_dir.clone();
        let xdg_dir = self.xdg_config_dir.clone();

        tokio::task::spawn_blocking(move || {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_xplan"));
            for var in [
                "XPLAN_PAT",
                "XPLAN_API_URL",
                "XPLAN_WORKSPACE",
                "XPLAN_PLAN",
                "XPLAN_PROFILE",
                "XPLAN_LOCALE",
                "XPLAN_CONFIG",
                "XPLAN_JSON",
                "XPLAN_QUIET",
                "XPLAN_REAUTH_TOKEN",
                "XPLAN_REAUTH_PASSWORD",
                "XPLANNER_PAT",
                "XPLANNER_API_URL",
                "XPLANNER_WORKSPACE",
                "XPLANNER_PLAN",
                "XPLANNER_PROFILE",
                "XPLANNER_LOCALE",
                "XPLANNER_CONFIG",
                "XPLANNER_JSON",
                "XPLANNER_QUIET",
                "XPLANNER_REAUTH_TOKEN",
                "XPLANNER_REAUTH_PASSWORD",
            ] {
                cmd.env_remove(var);
            }
            cmd.env("HOME", &home_dir)
                .env("XDG_CONFIG_HOME", &xdg_dir)
                .env("XPLAN_API_URL", &base_url);
            if let Some(ref token) = pat_owned {
                cmd.env("XPLAN_PAT", token);
            }
            cmd.args(&owned_args);

            let output = cmd
                .output()
                .map_err(|e| format!("failed to spawn xplan binary: {e}"))?;
            Ok(CliRun {
                code: output.status.code().unwrap_or(-1),
                stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            })
        })
        .await
        .map_err(|e| format!("spawn_blocking join error: {e}"))?
    }

    async fn api_json(
        &self,
        method: &str,
        path: &str,
        bearer: Option<&str>,
        body: Option<Value>,
    ) -> TestResult<(u16, Value)> {
        let url = format!("{}{path}", self.base_url);
        let method_owned = method.to_string();
        let bearer_owned = bearer.map(str::to_string);

        tokio::task::spawn_blocking(move || {
            let cfg = ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(15)))
                .http_status_as_error(false)
                .build();
            let agent = ureq::Agent::new_with_config(cfg);

            let mut resp = match method_owned.as_str() {
                "GET" => {
                    let mut req = agent.get(&url).header("Accept", "application/json");
                    if let Some(ref tok) = bearer_owned {
                        req = req.header("Authorization", &format!("Bearer {tok}"));
                    }
                    req.call()
                }
                "DELETE" => {
                    let mut req = agent.delete(&url).header("Accept", "application/json");
                    if let Some(ref tok) = bearer_owned {
                        req = req.header("Authorization", &format!("Bearer {tok}"));
                    }
                    req.call()
                }
                "POST" | "PATCH" | "PUT" => {
                    let bytes = match body {
                        Some(ref v) => {
                            serde_json::to_vec(v).map_err(|e| format!("serialize body: {e}"))?
                        }
                        None => b"{}".to_vec(),
                    };
                    let mut req = match method_owned.as_str() {
                        "POST" => agent.post(&url),
                        "PATCH" => agent.patch(&url),
                        _ => agent.put(&url),
                    }
                    .header("Accept", "application/json")
                    .header("Content-Type", "application/json");
                    if let Some(ref tok) = bearer_owned {
                        req = req.header("Authorization", &format!("Bearer {tok}"));
                    }
                    req.send(&bytes[..])
                }
                other => return Err(format!("unsupported method: {other}")),
            }
            .map_err(|e| format!("HTTP {method_owned} {url} failed: {e}"))?;

            let status = resp.status().as_u16();
            let text = resp
                .body_mut()
                .read_to_string()
                .map_err(|e| format!("read response body: {e}"))?;
            let parsed = if text.trim().is_empty() {
                json!({})
            } else {
                serde_json::from_str(&text).map_err(|e| {
                    format!("parse JSON from {url} (status {status}): {e}; body={text}")
                })?
            };
            Ok((status, parsed))
        })
        .await
        .map_err(|e| format!("spawn_blocking api_json join: {e}"))?
    }

    async fn setup_owner(&self) -> TestResult<(String, String)> {
        let (status, body) = self
            .api_json(
                "POST",
                "/api/v2/auth/setup",
                None,
                Some(json!({
                    "email": "owner@example.com",
                    "password": "OwnerPassword!2026",
                    "displayName": "Owner User",
                    "workspaceName": "E2E Workspace"
                })),
            )
            .await?;
        check_eq(&status, &201, "POST /api/v2/auth/setup status")?;
        let jwt = body
            .pointer("/tokens/accessToken")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("missing accessToken in setup response: {body}"))?
            .to_string();
        let ws_id = body
            .get("defaultWorkspaceId")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("missing defaultWorkspaceId in setup response: {body}"))?
            .to_string();
        Ok((jwt, ws_id))
    }

    async fn issue_device_pat(
        &self,
        owner_jwt: &str,
        client_type: &str,
        scopes: &[&str],
    ) -> TestResult<(String, String, String)> {
        let (init_status, init_body) = self
            .api_json(
                "POST",
                "/api/v2/auth/device/init",
                None,
                Some(json!({
                    "clientType": client_type,
                    "deviceName": format!("E2E {client_type} Device"),
                    "requestedScopes": scopes
                })),
            )
            .await?;
        check_eq(&init_status, &201, "device/init status")?;
        let connect_token = init_body
            .get("connectToken")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("missing connectToken: {init_body}"))?
            .to_string();
        let numeric_code = init_body
            .get("numericCode")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("missing numericCode: {init_body}"))?
            .to_string();
        check_eq(
            &init_body.get("clientType").and_then(Value::as_str),
            &Some(client_type),
            "device/init clientType",
        )?;

        let (approve_status, approve_body) = self
            .api_json(
                "POST",
                "/api/v2/auth/device/approve",
                Some(owner_jwt),
                Some(json!({
                    "connectToken": connect_token,
                    "numericCode": numeric_code
                })),
            )
            .await?;
        check_eq(&approve_status, &200, "device/approve status")?;
        check_eq(
            &approve_body.get("approved").and_then(Value::as_bool),
            &Some(true),
            "device/approve approved",
        )?;

        let (poll_status, poll_body) = self
            .api_json(
                "POST",
                "/api/v2/auth/device/poll",
                None,
                Some(json!({ "connectToken": connect_token })),
            )
            .await?;
        check_eq(&poll_status, &200, "device/poll status")?;
        check_eq(
            &poll_body.get("status").and_then(Value::as_str),
            &Some("approved"),
            "device/poll status field",
        )?;
        let pat_token = poll_body
            .get("patToken")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("missing patToken on first poll: {poll_body}"))?
            .to_string();
        let pat_id = poll_body
            .get("patId")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("missing patId on first poll: {poll_body}"))?
            .to_string();
        check(
            pat_token.starts_with("xp_pat_"),
            format!("expected xp_pat_ prefix, got {pat_token}"),
        )?;

        Ok((connect_token, pat_id, pat_token))
    }

    async fn create_manual_pat(
        &self,
        bearer_jwt: &str,
        name: &str,
        scopes: &[&str],
    ) -> TestResult<(String, String)> {
        let (status, body) = self
            .api_json(
                "POST",
                "/api/v2/auth/pats",
                Some(bearer_jwt),
                Some(json!({
                    "name": name,
                    "scopes": scopes
                })),
            )
            .await?;
        check_eq(&status, &201, "POST /api/v2/auth/pats status")?;
        let token = body
            .get("token")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("missing token in create_pat: {body}"))?
            .to_string();
        let id = body
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("missing id in create_pat: {body}"))?
            .to_string();
        Ok((id, token))
    }

    fn read_plan_current_seq(&self, plan_id: &str) -> TestResult<i64> {
        let conn = Connection::open(&self.db_path)
            .map_err(|e| format!("open sqlite {}: {e}", self.db_path.display()))?;
        conn.query_row(
            "SELECT current_seq FROM plans WHERE id = ?1",
            [plan_id],
            |row| row.get(0),
        )
        .map_err(|e| format!("query plans.current_seq: {e}"))
    }
}

fn find_command_by_path<'a>(commands: &'a [Value], target_path: &str) -> Option<&'a Value> {
    for cmd in commands {
        if cmd.get("path").and_then(Value::as_str) == Some(target_path) {
            return Some(cmd);
        }
        if let Some(subs) = cmd.get("subcommands").and_then(Value::as_array) {
            if let Some(found) = find_command_by_path(subs, target_path) {
                return Some(found);
            }
        }
    }
    None
}

fn collect_forbidden_keys(val: &Value, path: &str, hits: &mut Vec<String>) {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let next = format!("{path}.{k}");
                if S4_FORBIDDEN_KEYS.contains(&k.as_str()) {
                    hits.push(next.clone());
                }
                collect_forbidden_keys(v, &next, hits);
            }
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                collect_forbidden_keys(item, &format!("{path}[{idx}]"), hits);
            }
        }
        _ => {}
    }
}

// =============================================================================
// Test 1: Self-Discovery (`xplan commands -q`) & CLI-First ADR Compliance
// =============================================================================

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies globalFlags, all 24 domain groups, and policy metadata in one self-discovery check"
)]
async fn test_1_self_discovery_and_cli_first_adr() -> TestResult {
    let tmp = tempfile::tempdir().map_err(|e| format!("tempdir: {e}"))?;
    let home = tmp.path().join("home");
    let xdg = tmp.path().join("xdg");
    fs::create_dir_all(&home).map_err(|e| format!("mkdir home: {e}"))?;
    fs::create_dir_all(&xdg).map_err(|e| format!("mkdir xdg: {e}"))?;

    let home_compact = home.clone();
    let xdg_compact = xdg.clone();
    let compact_run = tokio::task::spawn_blocking(move || {
        let output = Command::new(env!("CARGO_BIN_EXE_xplan"))
            .env("HOME", &home_compact)
            .env("XDG_CONFIG_HOME", &xdg_compact)
            .args(["commands", "-q"])
            .output()
            .map_err(|e| format!("spawn xplan commands -q: {e}"))?;
        Ok::<CliRun, String>(CliRun {
            code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    })
    .await
    .map_err(|e| format!("join error: {e}"))??;

    check(
        compact_run.stdout.len() < 20_000,
        format!(
            "compact commands -q must be < 20 KB, got {} bytes",
            compact_run.stdout.len()
        ),
    )?;
    let compact_catalog = compact_run.require_ok("xplan commands -q (compact)")?;
    check_eq(
        &compact_catalog.get("mode").and_then(Value::as_str),
        &Some("compact"),
        "commands -q mode",
    )?;
    let compact_top: HashSet<&str> = compact_catalog
        .get("commands")
        .and_then(Value::as_array)
        .ok_or_else(|| "missing compact commands array".to_string())?
        .iter()
        .filter_map(|c| c.get("name").and_then(Value::as_str))
        .collect();
    check(
        compact_top.len() <= 14,
        format!(
            "compact commands must expose <= 14 canonical groups, got {}",
            compact_top.len()
        ),
    )?;
    for canonical in [
        "auth",
        "workspace",
        "plan",
        "wbs",
        "task",
        "record",
        "doc",
        "org",
        "search",
        "schema",
        "api",
        "guide",
        "doctor",
        "server",
    ] {
        check(
            compact_top.contains(canonical),
            format!("missing canonical group '{canonical}' in compact commands -q"),
        )?;
    }

    let run = tokio::task::spawn_blocking(move || {
        let output = Command::new(env!("CARGO_BIN_EXE_xplan"))
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &xdg)
            .args(["commands", "--full", "-q"])
            .output()
            .map_err(|e| format!("spawn xplan commands --full -q: {e}"))?;
        Ok::<CliRun, String>(CliRun {
            code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    })
    .await
    .map_err(|e| format!("join error: {e}"))??;

    check(
        run.stdout.len() > 50_000,
        format!(
            "commands --full -q must be > 50 KB, got {} bytes",
            run.stdout.len()
        ),
    )?;
    let catalog = run.require_ok("xplan commands --full -q")?;
    let global_flags = catalog
        .get("globalFlags")
        .and_then(Value::as_array)
        .ok_or_else(|| "missing globalFlags array".to_string())?;
    let commands = catalog
        .get("commands")
        .and_then(Value::as_array)
        .ok_or_else(|| "missing commands array".to_string())?;

    // CLI-First ADR: ZERO `--target` flag in globalFlags
    let has_target_flag = global_flags.iter().any(|f| {
        f.get("long").and_then(Value::as_str) == Some("--target")
            || f.get("name").and_then(Value::as_str) == Some("target")
    });
    check(
        !has_target_flag,
        "globalFlags must NOT contain deprecated --target flag",
    )?;

    // All 24 domain groups represented by their top-level commands
    let top_names: HashSet<&str> = commands
        .iter()
        .filter_map(|c| c.get("name").and_then(Value::as_str))
        .collect();
    let expected_domain_commands = [
        // Group 1-4: auth, discovery, workspace, plan
        "login",
        "logout",
        "whoami",
        "auth",
        "commands",
        "doctor",
        "guide",
        "workspace",
        "plan",
        // Group 5-8: wbs, task, gate, checklist
        "wbs",
        "task",
        "gate",
        "checklist",
        // Group 9-14: record, intake, doc, comment, file, link/assignee/label
        "record",
        "intake",
        "doc",
        "comment",
        "file",
        "link",
        "assignee",
        "label",
        // Group 15-22: team, resource, stakeholder, raci, assignment, weekly, snapshot, history/undo
        "team",
        "resource",
        "stakeholder",
        "raci",
        "assignment",
        "weekly",
        "snapshot",
        "history",
        "undo",
        // Group 23-24: views & governance/admin/finance
        "my-tasks",
        "home",
        "portfolio",
        "global",
        "profile",
        "member",
        "invite",
        "share",
        "audit",
        "finance",
    ];
    for expected in expected_domain_commands {
        check(
            top_names.contains(expected),
            format!("missing expected domain command '{expected}' in xplan commands -q"),
        )?;
    }

    // Policy metadata assertions
    let wbs_import = find_command_by_path(commands, "xplan wbs import")
        .ok_or_else(|| "missing xplan wbs import".to_string())?;
    check_eq(
        &wbs_import.get("dryRunSupported").and_then(Value::as_bool),
        &Some(true),
        "wbs import dryRunSupported",
    )?;

    let finance_summary = find_command_by_path(commands, "xplan finance summary")
        .ok_or_else(|| "missing xplan finance summary".to_string())?;
    check_eq(
        &finance_summary.get("s4Sensitive").and_then(Value::as_bool),
        &Some(true),
        "finance summary s4Sensitive",
    )?;

    let undo_cmd = find_command_by_path(commands, "xplan undo")
        .ok_or_else(|| "missing xplan undo".to_string())?;
    check_eq(
        &undo_cmd.get("destructive").and_then(Value::as_bool),
        &Some(true),
        "undo destructive",
    )?;

    Ok(())
}

// =============================================================================
// Test 2: Simulation 1 — Device Auth + Dry-Run Cycle Block + Execute + Idempotency
// =============================================================================

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end Simulation 1 pipeline: device auth, dry-run cycle block, repair, execute, and idempotency"
)]
async fn test_2_device_auth_dry_run_cycle_block_execute_and_idempotency() -> TestResult {
    let h = LiveHarness::spawn().await?;
    let (owner_jwt, ws_id) = h.setup_owner().await?;

    // 1. Device Auth (clientType="cli") + 1-time consume proof
    let (connect_token, _pat_id, cli_pat) = h
        .issue_device_pat(&owner_jwt, "cli", &["read", "write"])
        .await?;
    let (second_poll_status, second_poll_body) = h
        .api_json(
            "POST",
            "/api/v2/auth/device/poll",
            None,
            Some(json!({ "connectToken": connect_token })),
        )
        .await?;
    check_eq(&second_poll_status, &200, "2nd device/poll status")?;
    check(
        second_poll_body.get("patToken").is_none_or(Value::is_null),
        format!("2nd poll must not return patToken again: {second_poll_body}"),
    )?;

    // 2. CLI bootstrap: whoami, workspace ls/use, plan create/use/brief
    let whoami = h
        .run_cli(&["whoami", "-q"], Some(&cli_pat))
        .await?
        .require_ok("whoami")?;
    check_eq(
        &whoami.pointer("/user/email").and_then(Value::as_str),
        &Some("owner@example.com"),
        "whoami email",
    )?;
    check_eq(
        &whoami
            .pointer("/capabilities/actor/clientType")
            .and_then(Value::as_str),
        &Some("cli"),
        "whoami clientType",
    )?;

    let ws_ls = h
        .run_cli(&["workspace", "ls", "-q"], Some(&cli_pat))
        .await?
        .require_ok("workspace ls")?;
    check(
        ws_ls
            .get("workspaces")
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter()
                    .any(|w| w.get("id").and_then(Value::as_str) == Some(ws_id.as_str()))
            }),
        format!("workspace ls did not include {ws_id}: {ws_ls}"),
    )?;

    h.run_cli(&["workspace", "use", &ws_id, "-q"], Some(&cli_pat))
        .await?
        .require_ok("workspace use")?;

    let created_plan = h
        .run_cli(
            &[
                "plan",
                "create",
                "--name",
                "Q3 Delivery Plan",
                "--start-date",
                "2026-07-01",
                "--status-date",
                "2026-07-01",
                "-q",
            ],
            Some(&cli_pat),
        )
        .await?
        .require_ok("plan create")?;
    let plan_id = created_plan
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing plan id: {created_plan}"))?
        .to_string();

    h.run_cli(&["plan", "use", &plan_id, "-q"], Some(&cli_pat))
        .await?
        .require_ok("plan use")?;

    let brief = h
        .run_cli(
            &["plan", "brief", "--max-tokens", "4000", "-q"],
            Some(&cli_pat),
        )
        .await?
        .require_ok("plan brief")?;
    check_eq(
        &brief.pointer("/plan/id").and_then(Value::as_str),
        &Some(plan_id.as_str()),
        "plan brief plan.id",
    )?;

    // 3. Bundled WBS guide & pure-Rust import-path
    let guide = h
        .run_cli(&["wbs", "guide", "-q"], Some(&cli_pat))
        .await?
        .require_ok("wbs guide")?;
    check_eq(
        &guide.get("topic").and_then(Value::as_str),
        &Some("wbs"),
        "wbs guide topic",
    )?;

    let import_path_json = h
        .run_cli(
            &["wbs", "import-path", "--mkdir", "--name", "q3", "-q"],
            Some(&cli_pat),
        )
        .await?
        .require_ok("wbs import-path")?;
    let import_file_str = import_path_json
        .get("path")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing path in import-path: {import_path_json}"))?
        .to_string();
    let import_file = PathBuf::from(&import_file_str);
    check(
        import_file.parent().is_some_and(Path::is_dir),
        format!("import-path --mkdir did not create parent dir for {import_file_str}"),
    )?;

    // 4. Write cyclic WBS JSON (A -> B -> A) and verify default dry-run blocks with invariant_violation
    let seq_before = h.read_plan_current_seq(&plan_id)?;
    let cyclic_payload = json!({
        "baseSeq": seq_before,
        "tasks": [
            { "id": "wbs-a", "parentId": null, "name": "Task A", "duration": 3 },
            { "id": "wbs-b", "parentId": null, "name": "Task B", "duration": 2 }
        ],
        "dependencies": [
            { "predecessorId": "wbs-a", "successorId": "wbs-b", "depType": "FS", "lag": 0 },
            { "predecessorId": "wbs-b", "successorId": "wbs-a", "depType": "FS", "lag": 0 }
        ]
    });
    fs::write(
        &import_file,
        serde_json::to_string_pretty(&cyclic_payload).map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("write cyclic wbs json: {e}"))?;

    let _cycle_err = h
        .run_cli(&["wbs", "import", &import_file_str, "-q"], Some(&cli_pat))
        .await?
        .require_err_code("invariant_violation", "cyclic wbs import dry-run")?;
    let seq_after_cycle = h.read_plan_current_seq(&plan_id)?;
    check_eq(
        &seq_after_cycle,
        &seq_before,
        "INV-CLI-03 / FA-03: current_seq unchanged after cyclic dry-run",
    )?;

    // 5. Repair cycle -> dry-run succeeds with current_seq still unchanged
    let valid_payload = json!({
        "baseSeq": seq_before,
        "tasks": [
            { "id": "wbs-a", "parentId": null, "name": "Task A", "duration": 3 },
            { "id": "wbs-b", "parentId": null, "name": "Task B", "duration": 2 }
        ],
        "dependencies": [
            { "predecessorId": "wbs-a", "successorId": "wbs-b", "depType": "FS", "lag": 0 }
        ]
    });
    fs::write(
        &import_file,
        serde_json::to_string_pretty(&valid_payload).map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("write repaired wbs json: {e}"))?;

    let dry_ok = h
        .run_cli(&["wbs", "import", &import_file_str, "-q"], Some(&cli_pat))
        .await?
        .require_ok("repaired wbs import dry-run")?;
    check_eq(
        &dry_ok.get("dryRun").and_then(Value::as_bool),
        &Some(true),
        "repaired import dryRun=true",
    )?;
    let seq_after_dry = h.read_plan_current_seq(&plan_id)?;
    check_eq(
        &seq_after_dry,
        &seq_before,
        "INV-CLI-03: current_seq unchanged after valid dry-run",
    )?;

    // 6. Execute commit -> tasks committed; re-run --execute on SAME file -> deterministic clientOpId idempotent
    let exec_1 = h
        .run_cli(
            &["wbs", "import", &import_file_str, "--execute", "-q"],
            Some(&cli_pat),
        )
        .await?
        .require_ok("wbs import --execute (1st)")?;
    let op_id_1 = exec_1
        .get("clientOpId")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing clientOpId in exec_1: {exec_1}"))?
        .to_string();
    let applied_seq_1 = exec_1
        .pointer("/result/appliedSeq")
        .and_then(Value::as_i64)
        .ok_or_else(|| format!("missing appliedSeq in exec_1: {exec_1}"))?;
    check(
        applied_seq_1 > seq_before,
        format!("expected appliedSeq > {seq_before}, got {applied_seq_1}"),
    )?;

    let exec_2 = h
        .run_cli(
            &["wbs", "import", &import_file_str, "--execute", "-q"],
            Some(&cli_pat),
        )
        .await?
        .require_ok("wbs import --execute (2nd idempotent retry)")?;
    check_eq(
        &exec_2.get("clientOpId").and_then(Value::as_str),
        &Some(op_id_1.as_str()),
        "deterministic clientOpId on retry",
    )?;
    check_eq(
        &exec_2
            .pointer("/result/deduplicated")
            .and_then(Value::as_bool),
        &Some(true),
        "INV-CLI-06: deduplicated=true on retry",
    )?;
    check_eq(
        &exec_2.pointer("/result/appliedSeq").and_then(Value::as_i64),
        &Some(applied_seq_1),
        "INV-CLI-06: appliedSeq identical on retry",
    )?;

    let wbs_list_resp = h
        .run_cli(&["wbs", "ls", "-q"], Some(&cli_pat))
        .await?
        .require_ok("wbs ls after idempotent import")?;
    check_eq(
        &wbs_list_resp.get("count").and_then(Value::as_u64),
        &Some(2),
        "0 duplicate WBS rows after idempotent retry",
    )?;

    Ok(())
}

// =============================================================================
// Test 3: Core + Work + Gov Live Smoke
// =============================================================================

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end live smoke across core, work, attachment roundtrip, and governance domains"
)]
async fn test_3_core_work_and_gov_live_smoke() -> TestResult {
    let h = LiveHarness::spawn().await?;
    let (owner_jwt, ws_id) = h.setup_owner().await?;
    let (_pat_id, owner_pat) = h
        .create_manual_pat(&owner_jwt, "smoke-pat", &["read", "write", "admin"])
        .await?;

    h.run_cli(&["workspace", "use", &ws_id, "-q"], Some(&owner_pat))
        .await?
        .require_ok("workspace use")?;
    let plan = h
        .run_cli(
            &[
                "plan",
                "create",
                "--name",
                "Smoke Plan",
                "--start-date",
                "2026-08-01",
                "--status-date",
                "2026-08-01",
                "-q",
            ],
            Some(&owner_pat),
        )
        .await?
        .require_ok("plan create")?;
    let plan_id = plan
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing plan id: {plan}"))?
        .to_string();
    h.run_cli(&["plan", "use", &plan_id, "-q"], Some(&owner_pat))
        .await?
        .require_ok("plan use")?;

    // 1. Task + Gate (A3.1 fail-reason validation)
    let created_task = h
        .run_cli(
            &["task", "create", "--title", "Verify live CLI", "-q"],
            Some(&owner_pat),
        )
        .await?
        .require_ok("task create")?;
    check_eq(
        &created_task.get("humanKey").and_then(Value::as_str),
        &Some("TASK-1"),
        "task create humanKey",
    )?;

    let got_task = h
        .run_cli(&["task", "get", "TASK-1", "-q"], Some(&owner_pat))
        .await?
        .require_ok("task get TASK-1")?;
    check_eq(
        &got_task.get("title").and_then(Value::as_str),
        &Some("Verify live CLI"),
        "task get title",
    )?;

    let created_gate = h
        .run_cli(
            &[
                "gate",
                "create",
                "--task",
                "TASK-1",
                "--title",
                "QA Sign-off",
                "--gate-type",
                "qa",
                "-q",
            ],
            Some(&owner_pat),
        )
        .await?
        .require_ok("gate create")?;
    let gate_id = created_gate
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing gate id: {created_gate}"))?
        .to_string();

    // gate patch --status failed WITHOUT --fail-reason -> validation_failed
    h.run_cli(
        &["gate", "patch", &gate_id, "--status", "failed", "-q"],
        Some(&owner_pat),
    )
    .await?
    .require_err_code("validation_failed", "gate patch failed without fail-reason")?;

    // gate patch --status failed WITH --fail-reason -> succeeds
    let patched_gate = h
        .run_cli(
            &[
                "gate",
                "patch",
                &gate_id,
                "--status",
                "failed",
                "--fail-reason",
                "Regression in smoke check",
                "-q",
            ],
            Some(&owner_pat),
        )
        .await?
        .require_ok("gate patch failed with fail-reason")?;
    check_eq(
        &patched_gate.get("status").and_then(Value::as_str),
        &Some("failed"),
        "gate patched status",
    )?;
    check_eq(
        &patched_gate.get("failReason").and_then(Value::as_str),
        &Some("Regression in smoke check"),
        "gate patched failReason",
    )?;

    // 2. Record (risk -> get RISK-1 -> raise-issue)
    let created_risk = h
        .run_cli(
            &[
                "record",
                "create",
                "--kind",
                "risk",
                "--title",
                "External API rate limit",
                "--severity",
                "high",
                "-q",
            ],
            Some(&owner_pat),
        )
        .await?
        .require_ok("record create risk")?;
    check_eq(
        &created_risk.get("humanKey").and_then(Value::as_str),
        &Some("RISK-1"),
        "record create humanKey",
    )?;

    let got_risk = h
        .run_cli(&["record", "get", "RISK-1", "-q"], Some(&owner_pat))
        .await?
        .require_ok("record get RISK-1")?;
    check_eq(
        &got_risk.get("kind").and_then(Value::as_str),
        &Some("risk"),
        "record get kind",
    )?;

    let raised = h
        .run_cli(
            &[
                "record",
                "raise-issue",
                "RISK-1",
                "--severity",
                "high",
                "-q",
            ],
            Some(&owner_pat),
        )
        .await?
        .require_ok("record raise-issue RISK-1")?;
    check(
        raised.get("id").is_some() || raised.pointer("/issue/id").is_some(),
        format!("unexpected raise-issue payload: {raised}"),
    )?;

    // 3. Intake create -> accept INTAKE-1 --execute
    let created_intake = h
        .run_cli(
            &[
                "intake",
                "create",
                "--title",
                "Add CSV export filter",
                "--priority",
                "high",
                "--criteria",
                "Exports UTF-8 CSV",
                "-q",
            ],
            Some(&owner_pat),
        )
        .await?
        .require_ok("intake create")?;
    check_eq(
        &created_intake.get("humanKey").and_then(Value::as_str),
        &Some("INTAKE-1"),
        "intake create humanKey",
    )?;

    let accepted_intake = h
        .run_cli(
            &["intake", "accept", "INTAKE-1", "--execute", "-q"],
            Some(&owner_pat),
        )
        .await?
        .require_ok("intake accept INTAKE-1 --execute")?;
    check(
        accepted_intake.pointer("/task/id").is_some(),
        format!("intake accept did not return created task: {accepted_intake}"),
    )?;

    // 4. Doc create -> get DOC-1
    let created_doc = h
        .run_cli(
            &[
                "doc",
                "create",
                "--title",
                "Release Checklist",
                "--kind",
                "memo",
                "--visibility",
                "plan",
                "--plain-text",
                "All CLI v0.3.0 invariants verified.",
                "-q",
            ],
            Some(&owner_pat),
        )
        .await?
        .require_ok("doc create")?;
    let doc_key = created_doc
        .pointer("/summary/humanKey")
        .or_else(|| created_doc.get("humanKey"))
        .and_then(Value::as_str);
    check_eq(&doc_key, &Some("DOC-1"), "doc create humanKey")?;

    let got_doc = h
        .run_cli(&["doc", "get", "DOC-1", "-q"], Some(&owner_pat))
        .await?
        .require_ok("doc get DOC-1")?;
    check_eq(
        &got_doc.get("plainText").and_then(Value::as_str),
        &Some("All CLI v0.3.0 invariants verified."),
        "doc get plainText",
    )?;

    // 5. File upload + download byte-exact roundtrip
    let sample_bytes: Vec<u8> =
        b"XPlanFlow binary attachment payload \x00\x01\x02\xff END".to_vec();
    let upload_path = h.home_dir.join("spec-note.txt");
    let download_path = h.home_dir.join("spec-note-downloaded.txt");
    fs::write(&upload_path, &sample_bytes).map_err(|e| format!("write upload fixture: {e}"))?;
    let upload_str = upload_path.to_string_lossy().into_owned();
    let download_str = download_path.to_string_lossy().into_owned();

    let uploaded = h
        .run_cli(
            &[
                "file",
                "upload",
                &upload_str,
                "--entity-type",
                "document",
                "--entity-id",
                "DOC-1",
                "-q",
            ],
            Some(&owner_pat),
        )
        .await?
        .require_ok("file upload")?;
    let att_id = uploaded
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing attachment id: {uploaded}"))?
        .to_string();

    h.run_cli(
        &["file", "download", &att_id, "--out", &download_str, "-q"],
        Some(&owner_pat),
    )
    .await?
    .require_ok("file download")?;
    let downloaded_bytes =
        fs::read(&download_path).map_err(|e| format!("read downloaded file: {e}"))?;
    check_eq(
        &downloaded_bytes,
        &sample_bytes,
        "file upload/download byte-exact roundtrip",
    )?;

    // 6. Gov smoke: team, resource, weekly guide, history ls, undo without --yes
    h.run_cli(
        &["team", "create", "--name", "Core Platform", "-q"],
        Some(&owner_pat),
    )
    .await?
    .require_ok("team create")?;
    let teams = h
        .run_cli(&["team", "ls", "-q"], Some(&owner_pat))
        .await?
        .require_ok("team ls")?;
    check(
        teams
            .as_array()
            .is_some_and(|arr| arr.iter().any(|t| t["name"] == "Core Platform")),
        format!("team ls missing Core Platform: {teams}"),
    )?;

    h.run_cli(
        &[
            "resource",
            "create",
            "--name",
            "Jane Developer",
            "--role",
            "Engineer",
            "-q",
        ],
        Some(&owner_pat),
    )
    .await?
    .require_ok("resource create")?;
    let resources = h
        .run_cli(&["resource", "ls", "-q"], Some(&owner_pat))
        .await?
        .require_ok("resource ls")?;
    check(
        resources
            .as_array()
            .is_some_and(|arr| arr.iter().any(|r| r["name"] == "Jane Developer")),
        format!("resource ls missing Jane Developer: {resources}"),
    )?;

    let weekly_guide = h
        .run_cli(&["weekly", "guide", "-q"], Some(&owner_pat))
        .await?
        .require_ok("weekly guide")?;
    check_eq(
        &weekly_guide.get("topic").and_then(Value::as_str),
        &Some("weekly"),
        "weekly guide topic",
    )?;

    h.run_cli(&["history", "ls", "-q"], Some(&owner_pat))
        .await?
        .require_ok("history ls")?;

    // undo without --yes must fail with confirmation_required
    h.run_cli(&["undo", "-q"], Some(&owner_pat))
        .await?
        .require_err_code("confirmation_required", "undo without --yes")?;

    Ok(())
}

// =============================================================================
// Test 4: 6 Adversarial Security Vectors (A1-A6) & FA-01 Client Isolation
// =============================================================================

async fn invite_and_create_pat(
    h: &LiveHarness,
    owner_jwt: &str,
    ws_id: &str,
    invite_item: Value,
    email: &str,
    display_name: &str,
    pat_scopes: &[&str],
) -> TestResult<String> {
    let (inv_status, inv_body) = h
        .api_json(
            "POST",
            &format!("/api/v2/workspaces/{ws_id}/invites"),
            Some(owner_jwt),
            Some(json!({ "invites": [invite_item] })),
        )
        .await?;
    check_eq(&inv_status, &201, &format!("invite {email} status"))?;
    let invite_token = inv_body
        .pointer("/invites/0/token")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing invite token for {email}: {inv_body}"))?
        .to_string();

    let (signup_status, signup_body) = h
        .api_json(
            "POST",
            "/api/v2/auth/signup",
            None,
            Some(json!({
                "email": email,
                "password": "UserPassword!2026",
                "displayName": display_name,
                "inviteToken": invite_token
            })),
        )
        .await?;
    check_eq(&signup_status, &201, &format!("signup {email} status"))?;
    let user_jwt = signup_body
        .pointer("/tokens/accessToken")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing accessToken for {email}: {signup_body}"))?
        .to_string();

    let (_pat_id, pat) = h
        .create_manual_pat(&user_jwt, &format!("pat-{email}"), pat_scopes)
        .await?;
    Ok(pat)
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies all 6 adversarial security vectors (A1-A6) and FA-01 against one live server"
)]
async fn test_4_adversarial_security_vectors_a1_to_a6_and_fa01() -> TestResult {
    let h = LiveHarness::spawn().await?;
    let (owner_jwt, ws_id) = h.setup_owner().await?;
    let (_owner_pat_id, owner_pat) = h
        .create_manual_pat(&owner_jwt, "owner-full", &["read", "write", "admin"])
        .await?;

    // Seed workspace team, resource, workspace-visible plan (with S4 budget), and private plan
    h.run_cli(&["workspace", "use", &ws_id, "-q"], Some(&owner_pat))
        .await?
        .require_ok("owner workspace use")?;
    h.run_cli(
        &["team", "create", "--name", "Secret Team", "-q"],
        Some(&owner_pat),
    )
    .await?
    .require_ok("seed team")?;
    h.run_cli(
        &["resource", "create", "--name", "Internal Staff", "-q"],
        Some(&owner_pat),
    )
    .await?
    .require_ok("seed resource")?;

    let ws_plan = h
        .run_cli(
            &[
                "plan",
                "create",
                "--name",
                "Workspace Plan",
                "--visibility",
                "workspace",
                "--start-date",
                "2026-09-01",
                "--status-date",
                "2026-09-01",
                "-q",
            ],
            Some(&owner_pat),
        )
        .await?
        .require_ok("create workspace plan")?;
    let ws_plan_id = ws_plan
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing ws_plan_id: {ws_plan}"))?
        .to_string();

    let priv_plan = h
        .run_cli(
            &[
                "plan",
                "create",
                "--name",
                "Confidential Private Plan",
                "--visibility",
                "private",
                "--start-date",
                "2026-09-01",
                "--status-date",
                "2026-09-01",
                "-q",
            ],
            Some(&owner_pat),
        )
        .await?
        .require_ok("create private plan")?;
    let priv_plan_id = priv_plan
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing priv_plan_id: {priv_plan}"))?
        .to_string();

    h.run_cli(&["plan", "use", &ws_plan_id, "-q"], Some(&owner_pat))
        .await?
        .require_ok("owner plan use")?;
    h.run_cli(
        &[
            "finance",
            "budget",
            "set",
            "--total-budget",
            "500000000",
            "--target-labor-cost",
            "300000000",
            "--target-solution-cost",
            "100000000",
            "--target-expense-cost",
            "50000000",
            "--contingency-cost",
            "50000000",
            "--currency",
            "KRW",
            "-q",
        ],
        Some(&owner_pat),
    )
    .await?
    .require_ok("seed S4 budget on ws_plan")?;

    // -------------------------------------------------------------------------
    // A1: Read-only PAT (scopes: ["read"]) blocked on write with forbidden & 0 DB changes
    // -------------------------------------------------------------------------
    let (_ro_id, ro_pat) = h
        .create_manual_pat(&owner_jwt, "read-only-pat", &["read"])
        .await?;
    h.run_cli(
        &[
            "--plan",
            &ws_plan_id,
            "task",
            "create",
            "--title",
            "Unauthorized Write",
            "-q",
        ],
        Some(&ro_pat),
    )
    .await?
    .require_err_code("forbidden", "A1 read-only PAT task create")?;

    let tasks_after_a1 = h
        .run_cli(
            &["--plan", &ws_plan_id, "task", "ls", "-q"],
            Some(&owner_pat),
        )
        .await?
        .require_ok("A1 verify DB unchanged")?;
    check_eq(
        &tasks_after_a1.get("count").and_then(Value::as_u64),
        &Some(0),
        "A1 DB unchanged (0 tasks)",
    )?;

    // -------------------------------------------------------------------------
    // A2: Guest member (member_type='guest') -> team ls / resource ls == [], private plan -> not_found
    // -------------------------------------------------------------------------
    let guest_pat = invite_and_create_pat(
        &h,
        &owner_jwt,
        &ws_id,
        json!({
            "email": "guest@example.com",
            "planId": ws_plan_id,
            "role": "viewer",
            "memberType": "guest",
            "capCostView": false
        }),
        "guest@example.com",
        "External Guest",
        &["read"],
    )
    .await?;

    let guest_teams = h
        .run_cli(
            &["--workspace", &ws_id, "team", "ls", "-q"],
            Some(&guest_pat),
        )
        .await?
        .require_ok("A2 guest team ls")?;
    check_eq(&guest_teams, &json!([]), "A2 guest team ls must be []")?;

    let guest_resources = h
        .run_cli(
            &["--workspace", &ws_id, "resource", "ls", "-q"],
            Some(&guest_pat),
        )
        .await?
        .require_ok("A2 guest resource ls")?;
    check_eq(
        &guest_resources,
        &json!([]),
        "A2 guest resource ls must be []",
    )?;

    h.run_cli(
        &["--plan", &priv_plan_id, "plan", "brief", "-q"],
        Some(&guest_pat),
    )
    .await?
    .require_err_code("not_found", "A2 guest non-invited private plan brief")?;

    // -------------------------------------------------------------------------
    // A3: Non-cost.view editor -> finance summary forbidden, brief & portfolio have 0 S4 keys (INV-CLI-05)
    // -------------------------------------------------------------------------
    let editor_pat = invite_and_create_pat(
        &h,
        &owner_jwt,
        &ws_id,
        json!({
            "email": "editor@example.com",
            "role": "editor",
            "memberType": "member",
            "capCostView": false
        }),
        "editor@example.com",
        "Standard Editor",
        &["read", "write"],
    )
    .await?;

    h.run_cli(
        &["--plan", &ws_plan_id, "finance", "summary", "-q"],
        Some(&editor_pat),
    )
    .await?
    .require_err_code("forbidden", "A3 non-cost.view editor finance summary")?;

    let editor_brief = h
        .run_cli(
            &[
                "--plan",
                &ws_plan_id,
                "plan",
                "brief",
                "--include",
                "wbs,tasks,risks,gates,weekly,finance",
                "-q",
            ],
            Some(&editor_pat),
        )
        .await?
        .require_ok("A3 editor plan brief")?;
    let mut brief_s4_hits = Vec::new();
    collect_forbidden_keys(&editor_brief, "$", &mut brief_s4_hits);
    check(
        brief_s4_hits.is_empty(),
        format!("INV-CLI-05: editor plan brief leaked S4 keys: {brief_s4_hits:?}"),
    )?;

    let editor_portfolio = h
        .run_cli(
            &["--workspace", &ws_id, "portfolio", "-q"],
            Some(&editor_pat),
        )
        .await?
        .require_ok("A3 editor portfolio")?;
    let mut portfolio_s4_hits = Vec::new();
    collect_forbidden_keys(&editor_portfolio, "$", &mut portfolio_s4_hits);
    check(
        portfolio_s4_hits.is_empty(),
        format!("INV-CLI-05: editor portfolio leaked S4 keys: {portfolio_s4_hits:?}"),
    )?;

    // -------------------------------------------------------------------------
    // A4: INV-CLI-01 — XDG_CONFIG_HOME/xplanflow/config.toml has 0 `xp_pat_` bytes
    // -------------------------------------------------------------------------
    let config_path = h.xdg_config_dir.join("xplanflow").join("config.toml");
    check(
        config_path.is_file(),
        format!("A4 expected config.toml at {}", config_path.display()),
    )?;
    let config_raw =
        fs::read_to_string(&config_path).map_err(|e| format!("read config.toml: {e}"))?;
    check(
        !config_raw.contains("xp_pat_"),
        format!("A4 INV-CLI-01 violation: config.toml contains xp_pat_: {config_raw}"),
    )?;
    check(
        !config_raw.contains(&owner_pat),
        "A4 INV-CLI-01 violation: config.toml contains raw PAT secret",
    )?;

    // -------------------------------------------------------------------------
    // A5 / FA-01: Revoking clientType="cli" PAT fails CLI whoami (auth_error),
    //             while clientType="desktop" PAT and web JWT remain 200 OK
    // -------------------------------------------------------------------------
    let (_cli_ct, cli_pat_id, cli_pat) = h
        .issue_device_pat(&owner_jwt, "cli", &["read", "write"])
        .await?;
    let (_desk_ct, _desk_pat_id, desktop_pat) = h
        .issue_device_pat(&owner_jwt, "desktop", &["read", "write", "admin"])
        .await?;

    // Confirm CLI PAT works before revocation
    h.run_cli(&["whoami", "-q"], Some(&cli_pat))
        .await?
        .require_ok("A5 cli pat works prior to revoke")?;

    // Revoke ONLY the CLI PAT
    let (revoke_status, revoke_body) = h
        .api_json(
            "DELETE",
            &format!("/api/v2/auth/pats/{cli_pat_id}"),
            Some(&owner_jwt),
            None,
        )
        .await?;
    check_eq(&revoke_status, &200, "A5 revoke cli pat status")?;
    check_eq(
        &revoke_body.get("revoked").and_then(Value::as_bool),
        &Some(true),
        "A5 revoke cli pat body.revoked",
    )?;

    // Revoked CLI PAT -> auth_error
    h.run_cli(&["whoami", "-q"], Some(&cli_pat))
        .await?
        .require_err_code("auth_error", "A5 revoked CLI PAT whoami")?;

    // Desktop PAT -> 200 OK
    let (desk_status, _) = h
        .api_json("GET", "/api/v2/auth/me", Some(&desktop_pat), None)
        .await?;
    check_eq(
        &desk_status,
        &200,
        "A5/FA-01 desktop PAT remains 200 OK after CLI revoke",
    )?;

    // Web JWT -> 200 OK
    let (web_status, _) = h
        .api_json("GET", "/api/v2/auth/me", Some(&owner_jwt), None)
        .await?;
    check_eq(
        &web_status,
        &200,
        "A5/FA-01 web JWT remains 200 OK after CLI revoke",
    )?;

    // -------------------------------------------------------------------------
    // A6 / INV-CLI-06: Duplicate --client-op-id mutation retry -> same appliedSeq & 0 duplicates
    // -------------------------------------------------------------------------
    let fixed_op_id = "e2e-fixed-op-a6-001";
    let first_create = h
        .run_cli(
            &[
                "--plan",
                &ws_plan_id,
                "--client-op-id",
                fixed_op_id,
                "wbs",
                "create",
                "--name",
                "Idempotent WBS Task",
                "--duration",
                "4",
                "-q",
            ],
            Some(&owner_pat),
        )
        .await?
        .require_ok("A6 wbs create 1st attempt")?;
    let first_seq = first_create
        .pointer("/result/appliedSeq")
        .and_then(Value::as_i64)
        .ok_or_else(|| format!("A6 missing appliedSeq on 1st create: {first_create}"))?;

    let second_create = h
        .run_cli(
            &[
                "--plan",
                &ws_plan_id,
                "--client-op-id",
                fixed_op_id,
                "wbs",
                "create",
                "--name",
                "Idempotent WBS Task",
                "--duration",
                "4",
                "-q",
            ],
            Some(&owner_pat),
        )
        .await?
        .require_ok("A6 wbs create 2nd duplicate retry")?;
    let second_seq = second_create
        .pointer("/result/appliedSeq")
        .and_then(Value::as_i64)
        .ok_or_else(|| format!("A6 missing appliedSeq on 2nd create: {second_create}"))?;
    check_eq(
        &second_seq,
        &first_seq,
        "A6/INV-CLI-06 retry returns identical appliedSeq",
    )?;
    check_eq(
        &second_create
            .pointer("/result/deduplicated")
            .and_then(Value::as_bool),
        &Some(true),
        "A6/INV-CLI-06 retry returns deduplicated=true",
    )?;

    let wbs_after_a6 = h
        .run_cli(
            &["--plan", &ws_plan_id, "wbs", "ls", "-q"],
            Some(&owner_pat),
        )
        .await?
        .require_ok("A6 wbs ls")?;
    check_eq(
        &wbs_after_a6.get("count").and_then(Value::as_u64),
        &Some(1),
        "A6/INV-CLI-06 0 duplicate WBS tasks created",
    )?;

    Ok(())
}

// =============================================================================
// Test 5: BL-CLI-023 Ergonomics (`--help`, `search`, `schema`, `api`, grouped paths)
// =============================================================================

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end verification of 14-group taxonomy, offline search/schema, and live api escape hatch"
)]
async fn test_5_ergonomics_taxonomy_search_schema_and_live_api() -> TestResult {
    let h = LiveHarness::spawn().await?;
    let (owner_jwt, ws_id) = h.setup_owner().await?;
    let (_pat_id, owner_pat) = h
        .create_manual_pat(
            &owner_jwt,
            "Ergonomics Owner PAT",
            &["read", "write", "admin"],
        )
        .await?;

    // 1. Verify `--help` displays <= 15 visible top-level commands (14 canonical + help)
    let help_run = h.run_cli(&["--help"], None).await?;
    check_eq(&help_run.code, &0, "xplan --help exit code")?;
    let mut in_commands_section = false;
    let mut visible_help_commands = Vec::new();
    for line in help_run.stdout.lines() {
        if line.trim() == "Commands:" {
            in_commands_section = true;
            continue;
        }
        if in_commands_section {
            if line.trim().is_empty() {
                break;
            }
            if let Some(cmd_name) = line.split_whitespace().next() {
                visible_help_commands.push(cmd_name.to_string());
            }
        }
    }
    check(
        visible_help_commands.len() <= 15,
        format!(
            "expected <= 15 visible commands in --help, got {}: {visible_help_commands:?}",
            visible_help_commands.len()
        ),
    )?;
    check(
        !visible_help_commands.iter().any(|c| {
            matches!(
                c.as_str(),
                "login" | "finance" | "init" | "serve" | "db" | "mcp" | "commands"
            )
        }),
        format!("hidden aliases leaked into --help: {visible_help_commands:?}"),
    )?;

    // 2. Offline `xplan search` (no PAT needed, < 2 KB)
    let search_ko_run = h.run_cli(&["search", "주간보고", "-q"], None).await?;
    check(
        search_ko_run.stdout.len() < 2048,
        format!(
            "search 주간보고 exceeded 2 KB: {}",
            search_ko_run.stdout.len()
        ),
    )?;
    let search_ko = search_ko_run.require_ok("search 주간보고")?;
    check(
        search_ko
            .get("matches")
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter().any(|m| {
                    m.get("path")
                        .and_then(Value::as_str)
                        .is_some_and(|p| p.contains("plan weekly"))
                })
            }),
        format!("search 주간보고 did not match plan weekly: {search_ko}"),
    )?;

    let search_en_run = h.run_cli(&["search", "create task", "-q"], None).await?;
    check(
        search_en_run.stdout.len() < 2048,
        format!(
            "search create task exceeded 2 KB: {}",
            search_en_run.stdout.len()
        ),
    )?;
    let search_en = search_en_run.require_ok("search create task")?;
    check_eq(
        &search_en.pointer("/matches/0/path").and_then(Value::as_str),
        &Some("xplan task create"),
        "search create task top match",
    )?;

    // 3. Offline `xplan schema` (canonical & hidden alias resolution, < 4 KB)
    let schema_wbs_run = h.run_cli(&["schema", "wbs", "import", "-q"], None).await?;
    check(
        schema_wbs_run.stdout.len() < 4096,
        format!(
            "schema wbs import exceeded 4 KB: {}",
            schema_wbs_run.stdout.len()
        ),
    )?;
    let schema_wbs = schema_wbs_run.require_ok("schema wbs import")?;
    check_eq(
        &schema_wbs
            .pointer("/policy/dryRunSupported")
            .and_then(Value::as_bool),
        &Some(true),
        "schema wbs import dryRunSupported",
    )?;

    let schema_fin_run = h
        .run_cli(&["schema", "org", "finance", "summary", "-q"], None)
        .await?;
    check(
        schema_fin_run.stdout.len() < 4096,
        format!(
            "schema org finance summary exceeded 4 KB: {}",
            schema_fin_run.stdout.len()
        ),
    )?;
    let schema_fin = schema_fin_run.require_ok("schema org finance summary")?;
    check_eq(
        &schema_fin
            .pointer("/policy/s4Sensitive")
            .and_then(Value::as_bool),
        &Some(true),
        "schema org finance summary s4Sensitive",
    )?;

    // 4. Grouped canonical execution (`auth whoami`, `org team ls`, `plan weekly guide`)
    let grouped_whoami = h
        .run_cli(&["auth", "whoami", "-q"], Some(&owner_pat))
        .await?
        .require_ok("auth whoami")?;
    check_eq(
        &grouped_whoami
            .pointer("/user/email")
            .and_then(Value::as_str),
        &Some("owner@example.com"),
        "auth whoami email",
    )?;

    let grouped_teams = h
        .run_cli(&["-w", &ws_id, "org", "team", "ls", "-q"], Some(&owner_pat))
        .await?
        .require_ok("org team ls")?;
    check(
        grouped_teams.is_array(),
        format!("org team ls expected array: {grouped_teams}"),
    )?;

    let grouped_weekly_guide = h
        .run_cli(&["plan", "weekly", "guide", "-q"], None)
        .await?
        .require_ok("plan weekly guide")?;
    check_eq(
        &grouped_weekly_guide.get("topic").and_then(Value::as_str),
        &Some("weekly"),
        "plan weekly guide topic",
    )?;

    // 5. Live `xplan api`: unauthenticated GET /healthz + authenticated POST + DELETE --yes guard
    let health = h
        .run_cli(&["api", "GET", "/healthz", "-q"], None)
        .await?
        .require_ok("api GET /healthz")?;
    check_eq(
        &health.get("status").and_then(Value::as_str),
        &Some("ok"),
        "api GET /healthz status",
    )?;

    let created_plan = h
        .run_cli(
            &[
                "api",
                "POST",
                &format!("/workspaces/{ws_id}/plans"),
                "--data",
                r#"{"name":"API Escape Hatch Plan","startDate":"2026-08-01","statusDate":"2026-08-01"}"#,
                "-q",
            ],
            Some(&owner_pat),
        )
        .await?
        .require_ok("api POST create plan")?;
    let api_plan_id = created_plan
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing id from api POST plan: {created_plan}"))?
        .to_string();

    let created_task = h
        .run_cli(
            &[
                "api",
                "POST",
                &format!("/api/v2/plans/{api_plan_id}/execution-tasks"),
                "--data",
                r#"{"title":"Created via xplan api","rank":"a0"}"#,
                "-q",
            ],
            Some(&owner_pat),
        )
        .await?
        .require_ok("api POST create execution task")?;
    let api_task_id = created_task
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing task id from api POST: {created_task}"))?
        .to_string();

    // DELETE without --yes must fail with confirmation_required
    let _blocked_del = h
        .run_cli(
            &[
                "api",
                "DELETE",
                &format!("/api/v2/plans/{api_plan_id}/execution-tasks/{api_task_id}"),
                "-q",
            ],
            Some(&owner_pat),
        )
        .await?
        .require_err_code("confirmation_required", "api DELETE without --yes")?;

    // DELETE with --yes succeeds
    let _deleted = h
        .run_cli(
            &[
                "api",
                "DELETE",
                &format!("/api/v2/plans/{api_plan_id}/execution-tasks/{api_task_id}"),
                "--yes",
                "-q",
            ],
            Some(&owner_pat),
        )
        .await?
        .require_ok("api DELETE with --yes")?;

    // 6. INV-CLI-EN: Full-tree English-only verification across all 14 groups, full AST, all 6 guides, search, schema, and API errors
    assert_no_hangul("xplan --help", &help_run.stdout)?;

    for sub in [
        "auth",
        "workspace",
        "plan",
        "wbs",
        "task",
        "record",
        "doc",
        "org",
        "search",
        "schema",
        "api",
        "guide",
        "doctor",
        "server",
    ] {
        let sub_help = h.run_cli(&[sub, "--help"], None).await?;
        check_eq(&sub_help.code, &0, &format!("xplan {sub} --help exit"))?;
        assert_no_hangul(&format!("xplan {sub} --help"), &sub_help.stdout)?;
    }

    let full_ast_run = h.run_cli(&["commands", "--full", "-q"], None).await?;
    let _full_ast = full_ast_run.require_ok("commands --full -q for INV-CLI-EN")?;
    assert_no_hangul("xplan commands --full -q", &full_ast_run.stdout)?;

    for guide_args in [
        &["guide", "overview", "-q"][..],
        &["wbs", "guide", "-q"][..],
        &["task", "guide", "-q"][..],
        &["record", "guide", "-q"][..],
        &["doc", "guide", "-q"][..],
        &["plan", "weekly", "guide", "-q"][..],
    ] {
        let g_run = h.run_cli(guide_args, None).await?;
        let _g_val = g_run.require_ok(&format!("guide {guide_args:?}"))?;
        assert_no_hangul(&format!("guide {guide_args:?}"), &g_run.stdout)?;
    }

    // Korean search query must still resolve matches while returning English hints & metadata
    let search_ko_hint = search_ko.get("hint").and_then(Value::as_str).unwrap_or("");
    assert_no_hangul("search 주간보고 hint", search_ko_hint)?;

    let search_ko_auth_run = h.run_cli(&["search", "로그인", "-q"], None).await?;
    let search_ko_auth = search_ko_auth_run.require_ok("search 로그인")?;
    assert_no_hangul(
        "search 로그인 hint",
        search_ko_auth
            .get("hint")
            .and_then(Value::as_str)
            .unwrap_or(""),
    )?;
    if let Some(matches) = search_ko_auth.get("matches").and_then(Value::as_array) {
        check(
            matches
                .iter()
                .any(|m| m.get("path").and_then(Value::as_str) == Some("xplan auth login")),
            format!("search 로그인 did not match auth login: {search_ko_auth}"),
        )?;
        for m in matches {
            let m_path = m.get("path").and_then(Value::as_str).unwrap_or("");
            let m_about = m.get("about").and_then(Value::as_str).unwrap_or("");
            assert_no_hangul(&format!("search 로그인 match {m_path}"), m_about)?;
        }
    }

    let search_auth_en_run = h.run_cli(&["search", "auth", "-q"], None).await?;
    let _search_auth_en = search_auth_en_run.require_ok("search auth")?;
    assert_no_hangul("search auth stdout", &search_auth_en_run.stdout)?;

    let schema_api_run = h.run_cli(&["schema", "api", "-q"], None).await?;
    let _schema_api = schema_api_run.require_ok("schema api")?;
    assert_no_hangul("schema api stdout", &schema_api_run.stdout)?;

    let schema_auth_login_run = h.run_cli(&["schema", "auth", "login", "-q"], None).await?;
    let _schema_auth_login = schema_auth_login_run.require_ok("schema auth login")?;
    assert_no_hangul("schema auth login stdout", &schema_auth_login_run.stdout)?;

    // API error outputs (validation, confirmation guard, and remote 404/401) must be 100% English
    let bad_method_run = h
        .run_cli(&["api", "TRACE", "/healthz", "-q"], Some(&owner_pat))
        .await?;
    let _bad_method_err =
        bad_method_run.require_err_code("validation_failed", "api TRACE invalid method")?;
    assert_no_hangul("api TRACE error stderr", &bad_method_run.stderr)?;

    let blocked_del_en_run = h
        .run_cli(
            &[
                "api",
                "DELETE",
                &format!("/api/v2/plans/{api_plan_id}/execution-tasks/01NONEXISTENT000000000000"),
                "-q",
            ],
            Some(&owner_pat),
        )
        .await?;
    let _blocked_del_en =
        blocked_del_en_run.require_err_code("confirmation_required", "api DELETE confirmation")?;
    assert_no_hangul("api DELETE confirmation stderr", &blocked_del_en_run.stderr)?;

    let remote_404_run = h
        .run_cli(
            &[
                "api",
                "GET",
                "/api/v2/plans/01NONEXISTENT000000000000/brief",
                "-q",
            ],
            Some(&owner_pat),
        )
        .await?;
    let _remote_404 = remote_404_run.require_err_code("not_found", "api GET nonexistent plan")?;
    assert_no_hangul("api GET 404 stderr", &remote_404_run.stderr)?;

    let remote_401_run = h
        .run_cli(
            &["api", "GET", "/api/v2/auth/me", "-q"],
            Some("xp_pat_invalid_token_for_en_check"),
        )
        .await?;
    let _remote_401 = remote_401_run.require_err_code("auth_error", "api GET invalid token")?;
    assert_no_hangul("api GET 401 stderr", &remote_401_run.stderr)?;

    // 7. Backward-compatible legacy env fallback: XPLANNER_PAT + XPLANNER_API_URL work when XPLAN_* are unset
    let legacy_base_url = h.base_url.clone();
    let legacy_pat = owner_pat.clone();
    let legacy_home = h.home_dir.clone();
    let legacy_xdg = h.xdg_config_dir.clone();
    let legacy_run = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_xplan"));
        for var in [
            "XPLAN_PAT",
            "XPLAN_API_URL",
            "XPLAN_WORKSPACE",
            "XPLAN_PLAN",
            "XPLAN_PROFILE",
            "XPLAN_LOCALE",
            "XPLAN_CONFIG",
            "XPLAN_JSON",
            "XPLAN_QUIET",
            "XPLANNER_PAT",
            "XPLANNER_API_URL",
        ] {
            cmd.env_remove(var);
        }
        let output = cmd
            .env("HOME", &legacy_home)
            .env("XDG_CONFIG_HOME", &legacy_xdg)
            .env("XPLANNER_API_URL", &legacy_base_url)
            .env("XPLANNER_PAT", &legacy_pat)
            .args(["auth", "whoami", "-q"])
            .output()
            .map_err(|e| format!("spawn xplan with legacy XPLANNER_* env: {e}"))?;
        Ok::<CliRun, String>(CliRun {
            code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    })
    .await
    .map_err(|e| format!("join legacy env fallback: {e}"))??;
    let legacy_whoami = legacy_run.require_ok("legacy XPLANNER_PAT/XPLANNER_API_URL fallback")?;
    check_eq(
        &legacy_whoami.pointer("/user/email").and_then(Value::as_str),
        &Some("owner@example.com"),
        "legacy env fallback whoami email",
    )?;

    Ok(())
}
