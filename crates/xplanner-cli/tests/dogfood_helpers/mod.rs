//! Shared live-server harness, CLI execution wrapper, and assertion helpers
//! for `e2e_full_dogfood.rs` (`BL-CLI-032`).

pub(crate) mod adversarial_domain;
pub(crate) mod adversarial_security;
pub(crate) mod media;
pub(crate) mod phase_docs_media;
pub(crate) mod phase_gov_gc;
pub(crate) mod phase_plan_wbs;
pub(crate) mod phase_tasks_raid;

use std::fmt::Debug;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use rand::RngCore;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;
use xplanner_service::{AppConfig, AppService};

pub(crate) type TestResult<T = ()> = Result<T, String>;

pub(crate) const S4_FORBIDDEN_KEYS: &[&str] = &[
    "financialSummary",
    "totalBudget",
    "targetLaborCost",
    "targetSolutionCost",
    "targetExpenseCost",
    "contingencyCost",
    "costActuals",
    "taskActualCosts",
    "costEvm",
    "unitCost",
    "totalCost",
    "monthlyRate",
    "dailyRate",
    "billingRate",
    "defaultMonthlyRate",
    "defaultDailyRate",
];

pub(crate) fn check(cond: bool, msg: impl Into<String>) -> TestResult {
    if cond {
        Ok(())
    } else {
        Err(msg.into())
    }
}

pub(crate) fn check_eq<T: PartialEq + Debug>(left: &T, right: &T, label: &str) -> TestResult {
    if left == right {
        Ok(())
    } else {
        Err(format!("{label}: left={left:?} != right={right:?}"))
    }
}

pub(crate) fn contains_hangul(text: &str) -> bool {
    text.chars().any(|c| {
        ('\u{AC00}'..='\u{D7A3}').contains(&c)
            || ('\u{3130}'..='\u{318F}').contains(&c)
            || ('\u{1100}'..='\u{11FF}').contains(&c)
            || ('\u{A960}'..='\u{A97F}').contains(&c)
            || ('\u{D7B0}'..='\u{D7FF}').contains(&c)
    })
}

pub(crate) fn assert_no_hangul(label: &str, text: &str) -> TestResult {
    check(
        !contains_hangul(text),
        format!("INV-CLI-EN violation in {label}: unexpected Hangul in output: {text}"),
    )
}

pub(crate) fn str_at(val: &Value, pointer: &str, label: &str) -> TestResult<String> {
    val.pointer(pointer)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| format!("missing string at {pointer} ({label}): {val}"))
}

pub(crate) fn collect_s4_forbidden_keys(val: &Value, path: &str, hits: &mut Vec<String>) {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let child = format!("{path}.{k}");
                if S4_FORBIDDEN_KEYS.contains(&k.as_str()) {
                    hits.push(child.clone());
                }
                collect_s4_forbidden_keys(v, &child, hits);
            }
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                collect_s4_forbidden_keys(item, &format!("{path}[{idx}]"), hits);
            }
        }
        _ => {}
    }
}

pub(crate) fn schema_flag_possible_values(
    schema: &Value,
    long_name: &str,
) -> TestResult<Vec<String>> {
    let expected_long = if long_name.starts_with("--") {
        long_name.to_string()
    } else {
        format!("--{long_name}")
    };
    let flags = schema
        .get("flags")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("schema missing flags array: {schema}"))?;
    let flag = flags
        .iter()
        .find(|f| f.get("long").and_then(Value::as_str) == Some(expected_long.as_str()))
        .ok_or_else(|| format!("schema missing flag {expected_long}: {schema}"))?;
    let vals = flag
        .get("possibleValues")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("flag --{long_name} missing possibleValues: {flag}"))?;
    Ok(vals
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect())
}

pub(crate) struct CliRun {
    pub(crate) code: i32,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
}

impl CliRun {
    pub(crate) fn json_stdout(&self) -> TestResult<Value> {
        serde_json::from_str(&self.stdout).map_err(|err| {
            format!(
                "stdout is not valid JSON ({err}): stdout={:?}, stderr={:?}",
                self.stdout, self.stderr
            )
        })
    }

    pub(crate) fn json_stderr(&self) -> TestResult<Value> {
        serde_json::from_str(&self.stderr).map_err(|err| {
            format!(
                "stderr is not valid JSON ({err}): stdout={:?}, stderr={:?}",
                self.stdout, self.stderr
            )
        })
    }

    pub(crate) fn require_ok(&self, context: &str) -> TestResult<Value> {
        check(
            self.code == 0,
            format!(
                "{context}: expected exit 0, got {}: stdout={:?}, stderr={:?}",
                self.code, self.stdout, self.stderr
            ),
        )?;
        check(
            self.stderr.trim().is_empty(),
            format!("{context}: expected empty stderr, got {:?}", self.stderr),
        )?;
        self.json_stdout()
    }

    pub(crate) fn require_err_code(&self, expected_code: &str, context: &str) -> TestResult<Value> {
        check(
            self.code == 1,
            format!(
                "{context}: expected exit 1, got {}: stdout={:?}, stderr={:?}",
                self.code, self.stdout, self.stderr
            ),
        )?;
        check(
            self.stdout.trim().is_empty(),
            format!("{context}: expected empty stdout, got {:?}", self.stdout),
        )?;
        assert_no_hangul(context, &self.stderr)?;
        let err_json = self.json_stderr()?;
        let actual_code = err_json
            .pointer("/error/code")
            .and_then(Value::as_str)
            .unwrap_or("");
        check_eq(
            &actual_code,
            &expected_code,
            &format!("{context} error.code (full={err_json})"),
        )?;
        Ok(err_json)
    }
}

pub(crate) struct DogfoodHarness {
    tmp: TempDir,
    pub(crate) base_url: String,
    pub(crate) server_config_path: PathBuf,
    home_dir: PathBuf,
    xdg_config_dir: PathBuf,
    server_handle: tokio::task::JoinHandle<()>,
}

impl Drop for DogfoodHarness {
    fn drop(&mut self) {
        self.server_handle.abort();
    }
}

impl DogfoodHarness {
    pub(crate) async fn spawn() -> TestResult<Self> {
        let tmp = tempfile::tempdir().map_err(|e| format!("tempdir failed: {e}"))?;
        let root = tmp.path();
        let server_dir = root.join("server");
        let home_dir = root.join("home");
        let xdg_config_dir = root.join("xdg_config");
        let secrets_dir = server_dir.join("secrets");

        for dir in [&server_dir, &home_dir, &xdg_config_dir, &secrets_dir] {
            fs::create_dir_all(dir).map_err(|e| format!("create dir {}: {e}", dir.display()))?;
        }

        let mut jwt_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut jwt_bytes);
        let jwt_secret_file = secrets_dir.join("jwt.key");
        fs::write(&jwt_secret_file, hex::encode(jwt_bytes))
            .map_err(|e| format!("write jwt secret: {e}"))?;

        let mut cfg = AppConfig::default();
        cfg.server.host = "127.0.0.1".to_string();
        cfg.database.sqlite.path = server_dir.join("xplanflow.db");
        cfg.database.sqlite.backup_dir = server_dir.join("backups");
        cfg.storage.local.root_dir = server_dir.join("uploads");
        cfg.storage.local.thumb_cache_dir = server_dir.join("thumbs");
        cfg.storage.media.public_base_url.clear();
        cfg.runtime.data_dir = server_dir.clone();
        cfg.runtime.pid_file = server_dir.join("xplanflow.pid");
        cfg.runtime.log_dir = server_dir.join("logs");
        cfg.auth.jwt_secret_file = jwt_secret_file;
        cfg.auth.allow_self_signup = true;

        let server_config_path = server_dir.join("xplanflow.toml");
        let toml_text =
            toml::to_string_pretty(&cfg).map_err(|e| format!("serialize AppConfig: {e}"))?;
        fs::write(&server_config_path, toml_text)
            .map_err(|e| format!("write xplanflow.toml: {e}"))?;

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
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        Ok(Self {
            tmp,
            base_url: format!("http://{addr}"),
            server_config_path,
            home_dir,
            xdg_config_dir,
            server_handle,
        })
    }

    pub(crate) fn work_dir(&self) -> &Path {
        self.tmp.path()
    }

    pub(crate) async fn run_cli(&self, args: &[&str], pat: Option<&str>) -> TestResult<CliRun> {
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

    pub(crate) async fn api_json(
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
                serde_json::from_str(&text).unwrap_or_else(|_| json!({ "_rawText": text }))
            };
            Ok((status, parsed))
        })
        .await
        .map_err(|e| format!("spawn_blocking api_json join: {e}"))?
    }

    pub(crate) async fn setup_owner_pat(&self) -> TestResult<(String, String, String)> {
        let (status, body) = self
            .api_json(
                "POST",
                "/api/v2/auth/setup",
                None,
                Some(json!({
                    "email": "owner@dogfood.test",
                    "password": "OwnerPassword!2026",
                    "displayName": "Alice Owner",
                    "workspaceName": "Dogfood HQ"
                })),
            )
            .await?;
        check_eq(&status, &201, "POST /api/v2/auth/setup status")?;
        let jwt = str_at(&body, "/tokens/accessToken", "setup accessToken")?;
        let ws_id = str_at(&body, "/defaultWorkspaceId", "setup defaultWorkspaceId")?;
        let pat = self
            .create_pat(&jwt, "owner-dogfood", &["read", "write", "admin"])
            .await?;
        Ok((jwt, ws_id, pat))
    }

    pub(crate) async fn create_pat(
        &self,
        bearer_jwt: &str,
        name: &str,
        scopes: &[&str],
    ) -> TestResult<String> {
        let (status, body) = self
            .api_json(
                "POST",
                "/api/v2/auth/pats",
                Some(bearer_jwt),
                Some(json!({ "name": name, "scopes": scopes })),
            )
            .await?;
        check_eq(&status, &201, "POST /api/v2/auth/pats status")?;
        str_at(&body, "/token", "create_pat token")
    }

    pub(crate) async fn invite_member_pat(
        &self,
        owner_jwt: &str,
        ws_id: &str,
        invite_item: Value,
        email: &str,
        display_name: &str,
        pat_scopes: &[&str],
    ) -> TestResult<String> {
        let (inv_status, inv_body) = self
            .api_json(
                "POST",
                &format!("/api/v2/workspaces/{ws_id}/invites"),
                Some(owner_jwt),
                Some(json!({ "invites": [invite_item] })),
            )
            .await?;
        check_eq(&inv_status, &201, &format!("invite {email} status"))?;
        let token = str_at(&inv_body, "/invites/0/token", "invite token")?;

        let (signup_status, signup_body) = self
            .api_json(
                "POST",
                "/api/v2/auth/signup",
                None,
                Some(json!({
                    "email": email,
                    "password": "MemberPassword!2026",
                    "displayName": display_name,
                    "inviteToken": token
                })),
            )
            .await?;
        check_eq(&signup_status, &201, &format!("signup {email} status"))?;
        let user_jwt = str_at(&signup_body, "/tokens/accessToken", "member jwt")?;
        self.create_pat(&user_jwt, &format!("pat-{email}"), pat_scopes)
            .await
    }
}
