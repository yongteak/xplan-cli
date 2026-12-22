mod client_config;
mod cmd_api;
mod cmd_auth;
mod cmd_core;
mod cmd_gov;
mod cmd_work;
mod commands_meta;
mod daemon;
mod gc_blobs;
mod http_client;
mod mcp;
mod protocol;
mod secret_store;

use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use chrono::Duration as ChronoDuration;
use clap::error::ErrorKind;
use clap::parser::ValueSource;
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use rand::RngCore;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;
use xplanner_domain::StorageProvider;
use xplanner_service::{AppConfig, AppService, SetupOwnerInput};

use crate::client_config::{is_legacy_server_config_file, resolve_client_config_path};
use crate::cmd_api::{execute_api, ApiArgs};
use crate::cmd_auth::{
    execute_auth_with_server_config, execute_doctor, execute_login, execute_logout, execute_whoami,
    AuthAction, LoginArgs, LoginRuntimeOptions, LogoutArgs,
};
use crate::cmd_core::{
    execute_checklist, execute_gate, execute_guide, execute_plan, execute_task, execute_wbs,
    execute_workspace, ChecklistAction, CoreExecCtx, GateAction, GuideArgs, PlanAction, TaskAction,
    WbsAction, WorkspaceAction,
};
use crate::cmd_gov::{
    execute_assignment, execute_audit, execute_finance, execute_global, execute_history,
    execute_home, execute_invite, execute_member, execute_my_tasks, execute_org, execute_portfolio,
    execute_profile, execute_raci, execute_resource, execute_share, execute_snapshot,
    execute_stakeholder, execute_team, execute_undo, execute_weekly, AssignmentAction, AuditAction,
    FinanceAction, GlobalAction, HistoryAction, HomeArgs, InviteAction, MemberAction, MyTasksArgs,
    OrgAction, ProfileArgs, RaciAction, ResourceAction, ShareAction, SnapshotAction,
    StakeholderAction, TeamAction, UndoArgs, WeeklyAction,
};
use crate::cmd_work::{
    execute_assignee, execute_comment, execute_doc, execute_file, execute_intake, execute_label,
    execute_link, execute_record, AssigneeAction, CommentAction, DocAction, FileAction,
    IntakeAction, LabelAction, LinkAction, RecordAction,
};
use crate::commands_meta::{
    execute_schema, execute_search, format_catalog_human, format_compact_catalog_human,
    introspect_command_tree, introspect_compact_catalog, CommandsArgs, SchemaArgs, SearchArgs,
};
use crate::daemon::{
    LogRotationConfig, PidLock, ReloadOutcome, RotatingLogFile, DEFAULT_MAX_LOG_BYTES,
};
use crate::gc_blobs::GcBlobsOptions;
use crate::http_client::ClientRuntime;
use crate::mcp::{McpConfig, McpServer};
use crate::protocol::{
    detect_machine_mode, env_bool_with_fallback, env_var_with_fallback, write_error, CliError,
    GlobalOpts,
};
use crate::secret_store::OsKeyringSecretStore;

#[derive(Debug, Parser)]
#[command(
    name = "xplan",
    version,
    about = "XPlanFlow client CLI and self-hosted server operations tool (without frontend dist/)"
)]
struct Cli {
    /// Force machine-readable JSON output
    #[arg(long, global = true, env = "XPLAN_JSON", default_value_t = false)]
    json: bool,

    /// Suppress human prose and implicitly enable --json
    #[arg(
        short = 'q',
        long,
        global = true,
        env = "XPLAN_QUIET",
        default_value_t = false
    )]
    quiet: bool,

    /// Authentication profile name (defaults to `active_profile` in config.toml or `default`)
    #[arg(short = 'p', long, global = true, env = "XPLAN_PROFILE")]
    profile: Option<String>,

    /// Target workspace ULID
    #[arg(short = 'w', long, global = true, env = "XPLAN_WORKSPACE")]
    workspace: Option<String>,

    /// Target plan ULID
    #[arg(long, global = true, env = "XPLAN_PLAN")]
    plan: Option<String>,

    /// Content locale hint (ko | en)
    #[arg(long, global = true, env = "XPLAN_LOCALE")]
    locale: Option<String>,

    /// Override remote API server URL (or bind host for `serve`)
    #[arg(long, global = true, env = "XPLAN_API_URL")]
    host: Option<String>,

    /// Write idempotency key (auto-generates `UUIDv7` if omitted)
    #[arg(long, global = true)]
    client_op_id: Option<String>,

    /// Server config file path (defaults to ./xplanflow.toml or OS config dir)
    #[arg(short, long, global = true, env = "XPLAN_CONFIG")]
    config: Option<PathBuf>,

    /// Override log level (trace | debug | info | warn | error)
    #[arg(long, global = true)]
    log_level: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, Args)]
struct GcBlobsArgs {
    /// Grace period in days after soft delete (defaults to `storage.orphan_grace_hours`)
    #[arg(long)]
    grace_days: Option<u64>,
    /// Preview eligible blobs and reclaimable bytes without deleting files or updating DB
    #[arg(long)]
    dry_run: bool,
    /// Maximum number of attachments to process in one run
    #[arg(long, default_value_t = 500)]
    limit: usize,
}

#[derive(Debug, Clone, Args)]
struct InitArgs {
    /// Target directory to initialize (defaults to current working directory)
    #[arg(long, default_value = ".")]
    dir: PathBuf,
    /// Allow overwriting an existing xplanflow.toml
    #[arg(long)]
    force: bool,
}

#[derive(Debug, Clone, Copy, Args)]
struct ServeArgs {
    /// Override bind port (use global --host to override bind address)
    #[arg(long)]
    port: Option<u16>,
}

#[derive(Debug, Subcommand)]
#[expect(
    clippy::enum_variant_names,
    reason = "subcommand name is literally `xplan commands`"
)]
enum Commands {
    // =========================================================================
    // Canonical 14 top-level commands (visible in `xplan --help`, BL-CLI-023)
    // =========================================================================
    /// Authentication login, logout, current user, profiles, sessions, PATs, and reauth
    Auth {
        #[command(subcommand)]
        action: AuthAction,
    },
    /// Workspace management and global views (my-tasks, home, portfolio, docs, files, activity, profile)
    Workspace {
        #[command(subcommand)]
        action: WorkspaceAction,
    },
    /// Plan management, brief, core views, weekly reports, snapshots, history, and undo
    Plan {
        #[command(subcommand)]
        action: PlanAction,
    },
    /// WBS task and dependency CRUD, constraint release, bundled guide, and safe bulk import
    Wbs {
        #[command(subcommand)]
        action: WbsAction,
    },
    /// Execution task CRUD, QA gates, checklists, assignees, labels, comments, and links
    Task {
        #[command(subcommand)]
        action: TaskAction,
    },
    /// RAID records (issue, risk, decision, policy, change, assumption) and intake triage
    Record {
        #[command(subcommand)]
        action: RecordAction,
    },
    /// Plan documents (meeting notes, memos, references) and file attachments
    Doc {
        #[command(subcommand)]
        action: DocAction,
    },
    /// Organization teams, resources, stakeholders, RACI, members, invites, shares, audit, and [S4] finance
    Org {
        #[command(subcommand)]
        action: OrgAction,
    },
    /// Search available CLI commands offline by intent or keyword
    Search(SearchArgs),
    /// Inspect flags, positional arguments, and safety policy for a single command
    Schema(SchemaArgs),
    /// Call any authenticated `XPlanFlow` v2 HTTP API endpoint (`GET`/`POST`/`PUT`/`PATCH`/`DELETE`)
    Api(ApiArgs),
    /// Print bundled CLI guide Markdown (`overview`, `wbs`, `task`)
    Guide(GuideArgs),
    /// Run unified diagnostics for remote API, OS keyring, and local server DB/storage/daemon
    Doctor,
    /// Self-hosted server initialization, serving, daemon control, DB, admin, config, and blob GC
    Server {
        #[command(subcommand)]
        action: ServerAction,
    },

    // =========================================================================
    // Hidden backward-compatibility aliases (100% compatible with FA-02 and v0.3.0 scripts)
    // =========================================================================
    /// Log in to a remote `XPlanFlow` server with a 6-digit device code (`auth login` alias)
    #[command(hide = true)]
    Login(LoginArgs),
    /// Revoke remote PAT and clear local OS keyring secret and profile (`auth logout` alias)
    #[command(hide = true)]
    Logout(LogoutArgs),
    /// Show authenticated user, active profile, workspace, plan, and capabilities (`auth whoami` alias)
    #[command(hide = true)]
    Whoami,
    /// Print command catalog JSON for agent self-discovery (compact by default, `--full` for complete AST)
    #[command(hide = true)]
    Commands(CommandsArgs),
    /// List, create, transition, and delete execution task `QA Gate` items (`task gate` alias)
    #[command(hide = true)]
    Gate {
        #[command(subcommand)]
        action: GateAction,
    },
    /// Checklist item CRUD and conversion to execution tasks (`task checklist` alias)
    #[command(hide = true)]
    Checklist {
        #[command(subcommand)]
        action: ChecklistAction,
    },
    /// Intake request listing, editing, and atomic conversion to execution tasks (`record intake` alias)
    #[command(hide = true)]
    Intake {
        #[command(subcommand)]
        action: IntakeAction,
    },
    /// Shared threaded comments on plan entities (`task comment` alias)
    #[command(hide = true)]
    Comment {
        #[command(subcommand)]
        action: CommentAction,
    },
    /// Attachment metadata, multipart upload, safe download, and deletion (`doc file` alias)
    #[command(hide = true)]
    File {
        #[command(subcommand)]
        action: FileAction,
    },
    /// Many-to-many entity relation links within a plan (`task link` alias)
    #[command(hide = true)]
    Link {
        #[command(subcommand)]
        action: LinkAction,
    },
    /// List and assign execution task and RAID record assignees (`task assignee` alias)
    #[command(hide = true)]
    Assignee {
        #[command(subcommand)]
        action: AssigneeAction,
    },
    /// List and assign execution task and RAID record labels (`task label` alias)
    #[command(hide = true)]
    Label {
        #[command(subcommand)]
        action: LabelAction,
    },
    /// Workspace team CRUD and member assignment (`org team` alias)
    #[command(hide = true)]
    Team {
        #[command(subcommand)]
        action: TeamAction,
    },
    /// Workspace resources and S4 resource billing rates (`org resource` alias)
    #[command(hide = true)]
    Resource {
        #[command(subcommand)]
        action: ResourceAction,
    },
    /// Plan stakeholder CRUD and bulk replace (`org stakeholder` alias)
    #[command(hide = true)]
    Stakeholder {
        #[command(subcommand)]
        action: StakeholderAction,
    },
    /// Plan RACI matrix listing, dry-run validated bulk update, and deletion (`org raci` alias)
    #[command(hide = true)]
    Raci {
        #[command(subcommand)]
        action: RaciAction,
    },
    /// Plan resource assignment CRUD and bulk replace (`org assignment` alias)
    #[command(hide = true)]
    Assignment {
        #[command(subcommand)]
        action: AssignmentAction,
    },
    /// Weekly report draft, close, closed history, and bundled guide (`plan weekly` alias)
    #[command(hide = true)]
    Weekly {
        #[command(subcommand)]
        action: WeeklyAction,
    },
    /// Immutable plan snapshots (baseline / checkpoint / `weekly_closed`) (`plan snapshot` alias)
    #[command(hide = true)]
    Snapshot {
        #[command(subcommand)]
        action: SnapshotAction,
    },
    /// Plan change history listing (`plan history` alias)
    #[command(hide = true)]
    History {
        #[command(subcommand)]
        action: HistoryAction,
    },
    /// Undo the latest or specified transaction (requires `--yes`, `plan undo` alias)
    #[command(hide = true)]
    Undo(UndoArgs),
    /// List my tasks across the workspace (`workspace my-tasks` alias)
    #[command(hide = true)]
    MyTasks(MyTasksArgs),
    /// Show workspace home summary (`workspace home` alias)
    #[command(hide = true)]
    Home(HomeArgs),
    /// Show workspace portfolio summary (respects S4 permissions, `workspace portfolio` alias)
    #[command(hide = true)]
    Portfolio,
    /// Search workspace-wide documents, files, and activity (`workspace docs|files|activity` alias)
    #[command(hide = true)]
    Global {
        #[command(subcommand)]
        action: GlobalAction,
    },
    /// Show detailed workspace member profile (`workspace profile` alias)
    #[command(hide = true)]
    Profile(ProfileArgs),
    /// Workspace/plan members, impact analysis, ownership transfer, and break-glass (`org member` alias)
    #[command(hide = true)]
    Member {
        #[command(subcommand)]
        action: MemberAction,
    },
    /// Direct invites, public invite links, and access requests (`org invite` alias)
    #[command(hide = true)]
    Invite {
        #[command(subcommand)]
        action: InviteAction,
    },
    /// External read-only share links: create, update, rotate, revoke, and transfer (`org share` alias)
    #[command(hide = true)]
    Share {
        #[command(subcommand)]
        action: ShareAction,
    },
    /// Workspace audit log listing and CSV export (`org audit` alias)
    #[command(hide = true)]
    Audit {
        #[command(subcommand)]
        action: AuditAction,
    },
    /// [S4] Plan financial summary, budget, cost actuals, task costs, solutions, and assignment rates (`org finance` alias)
    #[command(hide = true)]
    Finance {
        #[command(subcommand)]
        action: FinanceAction,
    },
    /// Initialize default xplanflow.toml, data/upload directories, and JWT secret key (`server init` alias)
    #[command(hide = true)]
    Init(InitArgs),
    /// Inspect and validate server configuration (`server config` alias)
    #[command(hide = true)]
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Run the foreground API server (`server serve` alias)
    #[command(hide = true)]
    Serve(ServeArgs),
    /// Print OS-native service unit file (systemd / launchd) (`server service` alias)
    #[command(hide = true)]
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
    /// Database migrations, backup, integrity check, and blob GC (`server db` alias)
    #[command(hide = true)]
    Db {
        #[command(subcommand)]
        action: DbAction,
    },
    /// Purge expired soft-deleted attachment blobs (local/s3) (`server gc-blobs` alias)
    #[command(hide = true)]
    GcBlobs(GcBlobsArgs),
    /// Create initial owner and emergency admin password reset (`server admin` alias)
    #[command(hide = true)]
    Admin {
        #[command(subcommand)]
        action: AdminAction,
    },
    /// (Deprecated/frozen) Run the MCP stdio JSON-RPC 2.0 server (kept for compatibility)
    #[command(hide = true)]
    Mcp {
        /// `XPlanFlow` v2 HTTP API base URL (defaults to `XPLAN_API_URL` or `server.public_base_url`)
        #[arg(long, env = "XPLAN_API_URL")]
        api_url: Option<String>,
        /// Personal Access Token (`xp_pat_...`; defaults to `XPLAN_PAT` env var)
        #[arg(long, env = "XPLAN_PAT")]
        pat: Option<String>,
        /// Enable write tools (default false: `INV-022` read-only mode)
        #[arg(long, default_value_t = false)]
        allow_write: bool,
    },
}

#[derive(Debug, Clone, Copy, Subcommand)]
enum ConfigAction {
    /// Print the resolved config file path by search priority
    Path,
    /// Print the effective merged configuration
    Show,
    /// Validate config syntax, storage, and database settings
    Validate,
}

#[derive(Debug, Clone, Subcommand)]
enum ServerAction {
    /// Initialize default xplanflow.toml, data/upload directories, and JWT secret key
    Init(InitArgs),
    /// Run the foreground API server (Docker / systemd / launchd / dev standard)
    Serve(ServeArgs),
    /// Start the background daemon
    Start {
        /// Daemon log rotation threshold in bytes (default 10 MiB)
        #[arg(long, env = "XPLAN_MAX_LOG_BYTES", default_value_t = DEFAULT_MAX_LOG_BYTES)]
        max_log_bytes: u64,
    },
    /// Gracefully stop the running daemon (SIGTERM)
    Stop {
        /// Force immediate termination (SIGKILL)
        #[arg(long)]
        force: bool,
    },
    /// Restart the daemon
    Restart {
        /// Daemon log rotation threshold in bytes (default 10 MiB)
        #[arg(long, env = "XPLAN_MAX_LOG_BYTES", default_value_t = DEFAULT_MAX_LOG_BYTES)]
        max_log_bytes: u64,
    },
    /// Validate config, send SIGHUP to the running daemon, and rotate logs if needed
    Reload {
        /// Daemon log rotation threshold in bytes (default 10 MiB)
        #[arg(long, env = "XPLAN_MAX_LOG_BYTES", default_value_t = DEFAULT_MAX_LOG_BYTES)]
        max_log_bytes: u64,
    },
    /// Show daemon running status and PID
    Status,
    /// Print the last N lines of the server log file
    Logs {
        #[arg(short = 'n', long, default_value_t = 50)]
        lines: usize,
    },
    /// Print OS-native service unit file (systemd / launchd)
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
    /// Database migrations, backup, integrity check, and blob GC
    Db {
        #[command(subcommand)]
        action: DbAction,
    },
    /// Create initial owner and emergency admin password reset
    Admin {
        #[command(subcommand)]
        action: AdminAction,
    },
    /// Inspect config path, effective merged config, and validate settings
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Purge expired soft-deleted attachment blobs (local/s3)
    GcBlobs(GcBlobsArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ServiceTarget {
    Systemd,
    Launchd,
}

#[derive(Debug, Clone, Copy, Subcommand)]
enum ServiceAction {
    /// Print a systemd or launchd service unit template for the current binary and config path
    Print {
        #[arg(long, value_enum)]
        target: Option<ServiceTarget>,
    },
}

#[derive(Debug, Clone, Subcommand)]
enum DbAction {
    /// Apply database schema migrations
    Migrate,
    /// Create an online SQLite backup (`VACUUM INTO`)
    Backup {
        #[arg(long)]
        out: PathBuf,
    },
    /// Run `PRAGMA integrity_check`
    Integrity,
    /// Physically delete expired soft-deleted attachment blobs (local/s3) and record `purged_at`
    GcBlobs(GcBlobsArgs),
}

#[derive(Debug, Clone, Subcommand)]
enum AdminAction {
    /// Create the initial system Owner and default workspace, outputting a one-time recovery key
    CreateOwner {
        #[arg(long)]
        email: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        password: String,
        #[arg(long)]
        workspace: Option<String>,
    },
    /// Force-reset password and recovery key for a user who lost their recovery key (revokes all sessions and personal access tokens, pauses public shares, revokes pending invites)
    ResetPassword {
        #[arg(long)]
        email: String,
        #[arg(long)]
        password: String,
    },
}

#[tokio::main]
async fn main() {
    let raw_args: Vec<String> = std::env::args().collect();
    let fallback_machine_mode = detect_machine_mode(
        raw_args.iter().any(|a| a == "--json")
            || env_bool_with_fallback("XPLAN_JSON", "XPLANNER_JSON"),
        raw_args.iter().any(|a| a == "-q" || a == "--quiet")
            || env_bool_with_fallback("XPLAN_QUIET", "XPLANNER_QUIET"),
    );

    let matches = match Cli::command().try_get_matches_from(&raw_args) {
        Ok(m) => m,
        Err(err) => {
            if matches!(
                err.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) {
                let _ = err.print();
                std::process::exit(0);
            }
            let cli_err = CliError::validation_failed(err.to_string());
            let mut stderr = io::stderr().lock();
            let _ = write_error(&mut stderr, &cli_err, fallback_machine_mode);
            std::process::exit(1);
        }
    };

    let host_from_cli = matches.value_source("host") == Some(ValueSource::CommandLine);
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(parsed) => parsed,
        Err(err) => {
            let cli_err = CliError::validation_failed(err.to_string());
            let mut stderr = io::stderr().lock();
            let _ = write_error(&mut stderr, &cli_err, fallback_machine_mode);
            std::process::exit(1);
        }
    };

    let json = cli.json || env_bool_with_fallback("XPLAN_JSON", "XPLANNER_JSON");
    let quiet = cli.quiet || env_bool_with_fallback("XPLAN_QUIET", "XPLANNER_QUIET");
    let globals = GlobalOpts {
        json: json || quiet,
        quiet,
        profile: cli
            .profile
            .or_else(|| env_var_with_fallback("XPLAN_PROFILE", "XPLANNER_PROFILE")),
        workspace: cli
            .workspace
            .or_else(|| env_var_with_fallback("XPLAN_WORKSPACE", "XPLANNER_WORKSPACE")),
        plan: cli
            .plan
            .or_else(|| env_var_with_fallback("XPLAN_PLAN", "XPLANNER_PLAN")),
        locale: cli
            .locale
            .or_else(|| env_var_with_fallback("XPLAN_LOCALE", "XPLANNER_LOCALE")),
        host: cli
            .host
            .or_else(|| env_var_with_fallback("XPLAN_API_URL", "XPLANNER_API_URL")),
        host_from_cli,
        client_op_id: cli.client_op_id,
        config: cli.config.or_else(|| {
            env_var_with_fallback("XPLAN_CONFIG", "XPLANNER_CONFIG").map(PathBuf::from)
        }),
        log_level: cli.log_level,
        machine_mode: detect_machine_mode(json, quiet),
    };

    if let Err(err) = run(cli.command, &globals).await {
        let mut stderr = io::stderr().lock();
        let _ = write_error(&mut stderr, &err, globals.machine_mode);
        std::process::exit(1);
    }
}

async fn run(command: Commands, globals: &GlobalOpts) -> Result<(), CliError> {
    let server_config_path = resolve_config_path(globals.config.as_deref());
    let client_config_path = resolve_client_config_path();
    let env_pat = env_var_with_fallback("XPLAN_PAT", "XPLANNER_PAT");
    let secret_store = OsKeyringSecretStore;

    match command {
        Commands::Login(_)
        | Commands::Logout(_)
        | Commands::Whoami
        | Commands::Auth { .. }
        | Commands::Commands(_)
        | Commands::Search(_)
        | Commands::Schema(_)
        | Commands::Api(_)
        | Commands::Doctor => run_auth_and_meta_command(
            command,
            globals,
            &client_config_path,
            &server_config_path,
            env_pat.as_deref(),
            &secret_store,
        ),
        Commands::Guide(_)
        | Commands::Workspace { .. }
        | Commands::Plan { .. }
        | Commands::Wbs { .. }
        | Commands::Task { .. }
        | Commands::Gate { .. }
        | Commands::Checklist { .. } => {
            let core_ctx = CoreExecCtx::new(
                globals,
                &client_config_path,
                env_pat.as_deref(),
                &secret_store,
            );
            run_core_command(command, globals, &core_ctx)
        }
        Commands::Record { .. }
        | Commands::Intake { .. }
        | Commands::Doc { .. }
        | Commands::Comment { .. }
        | Commands::File { .. }
        | Commands::Link { .. }
        | Commands::Assignee { .. }
        | Commands::Label { .. } => {
            let (payload, human) = run_work_command(
                command,
                globals,
                &client_config_path,
                env_pat.as_deref(),
                &secret_store,
            )?;
            globals.emit_success(&payload, &human)
        }
        cmd @ (Commands::Org { .. }
        | Commands::Team { .. }
        | Commands::Resource { .. }
        | Commands::Stakeholder { .. }
        | Commands::Raci { .. }
        | Commands::Assignment { .. }
        | Commands::Weekly { .. }
        | Commands::Snapshot { .. }
        | Commands::History { .. }
        | Commands::Undo(_)
        | Commands::MyTasks(_)
        | Commands::Home(_)
        | Commands::Portfolio
        | Commands::Global { .. }
        | Commands::Profile(_)
        | Commands::Member { .. }
        | Commands::Invite { .. }
        | Commands::Share { .. }
        | Commands::Audit { .. }
        | Commands::Finance { .. }) => {
            let runtime = ClientRuntime::load(globals, client_config_path, env_pat, &secret_store)?;
            let (payload, human) = dispatch_gov_command(&cmd, &runtime)?;
            globals.emit_success(&payload, &human)
        }
        other => run_server_ops(other, globals, server_config_path).await,
    }
}

fn run_auth_and_meta_command(
    command: Commands,
    globals: &GlobalOpts,
    client_config_path: &Path,
    server_config_path: &Path,
    env_pat: Option<&str>,
    secret_store: &dyn crate::secret_store::SecretStore,
) -> Result<(), CliError> {
    let (payload, human) = match command {
        Commands::Login(args) => {
            let opts = LoginRuntimeOptions::from_args(&args, globals);
            execute_login(
                &args,
                globals,
                client_config_path,
                server_config_path,
                secret_store,
                opts,
            )?
        }
        Commands::Logout(args) => {
            execute_logout(&args, globals, client_config_path, env_pat, secret_store)?
        }
        Commands::Whoami => execute_whoami(globals, client_config_path, env_pat, secret_store)?,
        Commands::Auth { action } => execute_auth_with_server_config(
            &action,
            globals,
            client_config_path,
            server_config_path,
            env_pat,
            secret_store,
        )?,
        Commands::Commands(args) => {
            let root = Cli::command();
            if args.full {
                let catalog = introspect_command_tree(&root);
                let payload = serde_json::to_value(&catalog).map_err(|err| {
                    CliError::api_error(format!("Failed to serialize command catalog: {err}"))
                })?;
                let human = format_catalog_human(&catalog);
                (payload, human)
            } else {
                let compact = introspect_compact_catalog(&root);
                let payload = serde_json::to_value(&compact).map_err(|err| {
                    CliError::api_error(format!("Failed to serialize compact catalog: {err}"))
                })?;
                let human = format_compact_catalog_human(&compact);
                (payload, human)
            }
        }
        Commands::Search(args) => {
            let root = Cli::command();
            execute_search(&root, &args)?
        }
        Commands::Schema(args) => {
            let root = Cli::command();
            execute_schema(&root, &args)?
        }
        Commands::Api(args) => {
            execute_api(&args, globals, client_config_path, env_pat, secret_store)?
        }
        Commands::Doctor => {
            let server_cfg = load_or_default_config(server_config_path)?;
            execute_doctor(
                globals,
                client_config_path,
                server_config_path,
                &server_cfg,
                env_pat,
                secret_store,
            )?
        }
        _ => return Ok(()),
    };
    globals.emit_success(&payload, &human)
}

fn run_core_command(
    command: Commands,
    globals: &GlobalOpts,
    core_ctx: &CoreExecCtx<'_>,
) -> Result<(), CliError> {
    let (payload, human) = match command {
        Commands::Guide(args) => execute_guide(&args),
        Commands::Workspace { action } => execute_workspace(&action, core_ctx)?,
        Commands::Plan { action } => execute_plan(&action, core_ctx)?,
        Commands::Wbs { action } => execute_wbs(&action, core_ctx)?,
        Commands::Task { action } => execute_task(&action, core_ctx)?,
        Commands::Gate { action } => execute_gate(&action, core_ctx)?,
        Commands::Checklist { action } => execute_checklist(&action, core_ctx)?,
        _ => return Ok(()),
    };
    globals.emit_success(&payload, &human)
}

fn run_work_command(
    command: Commands,
    globals: &GlobalOpts,
    client_config_path: &Path,
    env_pat: Option<&str>,
    secret_store: &dyn crate::secret_store::SecretStore,
) -> Result<(serde_json::Value, String), CliError> {
    match command {
        Commands::Record { action } => {
            execute_record(&action, globals, client_config_path, env_pat, secret_store)
        }
        Commands::Intake { action } => {
            execute_intake(&action, globals, client_config_path, env_pat, secret_store)
        }
        Commands::Doc { action } => {
            execute_doc(&action, globals, client_config_path, env_pat, secret_store)
        }
        Commands::Comment { action } => {
            execute_comment(&action, globals, client_config_path, env_pat, secret_store)
        }
        Commands::File { action } => {
            execute_file(&action, globals, client_config_path, env_pat, secret_store)
        }
        Commands::Link { action } => {
            execute_link(&action, globals, client_config_path, env_pat, secret_store)
        }
        Commands::Assignee { action } => {
            execute_assignee(&action, globals, client_config_path, env_pat, secret_store)
        }
        Commands::Label { action } => {
            execute_label(&action, globals, client_config_path, env_pat, secret_store)
        }
        _ => Err(CliError::api_error(
            "Unexpected work domain command dispatch",
        )),
    }
}

fn dispatch_gov_command(
    command: &Commands,
    runtime: &ClientRuntime<'_>,
) -> Result<(serde_json::Value, String), CliError> {
    match command {
        Commands::Org { action } => execute_org(action, runtime),
        Commands::Team { action } => execute_team(action, runtime),
        Commands::Resource { action } => execute_resource(action, runtime),
        Commands::Stakeholder { action } => execute_stakeholder(action, runtime),
        Commands::Raci { action } => execute_raci(action, runtime),
        Commands::Assignment { action } => execute_assignment(action, runtime),
        Commands::Weekly { action } => execute_weekly(action, runtime),
        Commands::Snapshot { action } => execute_snapshot(action, runtime),
        Commands::History { action } => execute_history(action, runtime),
        Commands::Undo(args) => execute_undo(args, runtime),
        Commands::MyTasks(args) => execute_my_tasks(args, runtime),
        Commands::Home(args) => execute_home(args, runtime),
        Commands::Portfolio => execute_portfolio(runtime),
        Commands::Global { action } => execute_global(action, runtime),
        Commands::Profile(args) => execute_profile(args, runtime),
        Commands::Member { action } => execute_member(action, runtime),
        Commands::Invite { action } => execute_invite(action, runtime),
        Commands::Share { action } => execute_share(action, runtime),
        Commands::Audit { action } => execute_audit(action, runtime),
        Commands::Finance { action } => execute_finance(action, runtime),
        _ => Err(CliError::api_error(
            "Unexpected governance domain command dispatch",
        )),
    }
}

async fn run_server_ops(
    command: Commands,
    globals: &GlobalOpts,
    server_config_path: PathBuf,
) -> Result<(), CliError> {
    match command {
        Commands::Init(args) => cmd_init(&args.dir, args.force),
        Commands::Config { action } => cmd_config(action, &server_config_path),
        Commands::Serve(args) => run_serve_command(args, globals, server_config_path).await,
        Commands::Server { action } => cmd_server(action, globals, &server_config_path).await,
        Commands::Service { action } => cmd_service(action, &server_config_path),
        Commands::Db { action } => cmd_db(action, load_or_default_config(&server_config_path)?),
        Commands::GcBlobs(args) => cmd_gc_blobs(args, load_or_default_config(&server_config_path)?),
        Commands::Admin { action } => {
            cmd_admin(action, load_or_default_config(&server_config_path)?)
        }
        Commands::Mcp {
            api_url,
            pat,
            allow_write,
        } => {
            let cfg = load_or_default_config(&server_config_path)?;
            let resolved_url = api_url
                .or_else(|| env_var_with_fallback("XPLAN_API_URL", "XPLANNER_API_URL"))
                .filter(|u| !u.trim().is_empty())
                .unwrap_or_else(|| cfg.server.public_base_url.clone());
            let resolved_pat = pat.or_else(|| env_var_with_fallback("XPLAN_PAT", "XPLANNER_PAT"));
            let server = McpServer::new(&McpConfig {
                api_url: resolved_url,
                pat: resolved_pat,
                allow_write,
            });
            server
                .serve_stdio()
                .map_err(|err| CliError::api_error(format!("MCP server runtime error: {err}")))?;
            Ok(())
        }
        _ => Ok(()),
    }
}

async fn run_serve_command(
    args: ServeArgs,
    globals: &GlobalOpts,
    config_path: PathBuf,
) -> Result<(), CliError> {
    let mut cfg = load_or_default_config(&config_path)?;
    if globals.host_from_cli {
        if let Some(ref h) = globals.host {
            cfg.server.host.clone_from(h);
        }
    }
    if let Some(p) = args.port {
        cfg.server.port = p;
    }
    init_tracing(
        globals
            .log_level
            .as_deref()
            .unwrap_or(&cfg.runtime.log_level),
        &cfg.runtime.log_format,
    );
    cmd_serve(cfg, config_path).await
}

fn resolve_config_path(explicit: Option<&Path>) -> PathBuf {
    let cwd_primary = PathBuf::from("xplanflow.toml");
    let cwd_legacy = PathBuf::from("xplanner.toml");
    let os_config_dir = dirs::config_dir();
    resolve_config_path_with(
        explicit,
        &cwd_primary,
        &cwd_legacy,
        os_config_dir.as_deref(),
    )
}

fn resolve_config_path_with(
    explicit: Option<&Path>,
    cwd_primary: &Path,
    cwd_legacy: &Path,
    os_config_dir: Option<&Path>,
) -> PathBuf {
    if let Some(path) = explicit {
        return path.to_path_buf();
    }
    if cwd_primary.is_file() {
        return cwd_primary.to_path_buf();
    }
    if cwd_legacy.is_file() {
        return cwd_legacy.to_path_buf();
    }
    if let Some(dir) = os_config_dir {
        let server_candidate = dir.join("xplanflow").join("xplanflow.toml");
        if server_candidate.is_file() {
            return server_candidate;
        }
        let legacy_server_candidate = dir.join("xplanner").join("xplanner.toml");
        if legacy_server_candidate.is_file() {
            return legacy_server_candidate;
        }
        let legacy_xplanflow_config = dir.join("xplanflow").join("config.toml");
        if is_legacy_server_config_file(&legacy_xplanflow_config) {
            return legacy_xplanflow_config;
        }
        let legacy_xplanner_config = dir.join("xplanner").join("config.toml");
        if is_legacy_server_config_file(&legacy_xplanner_config) {
            return legacy_xplanner_config;
        }
    }
    cwd_primary.to_path_buf()
}

fn load_or_default_config(path: &Path) -> Result<AppConfig, CliError> {
    if path.is_file() {
        AppConfig::load_from_path(path)
            .map_err(|err| CliError::config_error(format!("Failed to load server config: {err}")))
    } else {
        Ok(AppConfig::default())
    }
}

fn init_tracing(level: &str, format: &str) {
    let filter = EnvFilter::try_new(level).unwrap_or_else(|_| EnvFilter::new("info"));
    if let Some(log_path) =
        env_var_with_fallback("XPLAN_DAEMON_LOG_PATH", "XPLANNER_DAEMON_LOG_PATH")
    {
        let max_bytes = env_var_with_fallback("XPLAN_MAX_LOG_BYTES", "XPLANNER_MAX_LOG_BYTES")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(DEFAULT_MAX_LOG_BYTES);
        if let Ok(rot) = RotatingLogFile::open(
            log_path,
            LogRotationConfig {
                max_log_bytes: max_bytes,
                ..LogRotationConfig::default()
            },
        ) {
            let writer = std::sync::Mutex::new(rot);
            if format.eq_ignore_ascii_case("json") {
                let _ = tracing_subscriber::fmt()
                    .with_env_filter(filter)
                    .with_writer(writer)
                    .with_ansi(false)
                    .json()
                    .try_init();
            } else {
                let _ = tracing_subscriber::fmt()
                    .with_env_filter(filter)
                    .with_writer(writer)
                    .with_ansi(false)
                    .try_init();
            }
            return;
        }
    }
    if format.eq_ignore_ascii_case("json") {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .try_init();
    } else {
        let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
    }
}

fn cmd_init(dir: &Path, force: bool) -> Result<(), CliError> {
    fs::create_dir_all(dir)?;
    let cfg_path = dir.join("xplanflow.toml");
    if cfg_path.exists() && !force {
        return Err(CliError::config_error(format!(
            "Config file already exists: {} (pass --force to overwrite)",
            cfg_path.display()
        )));
    }

    fs::write(&cfg_path, AppConfig::example_toml())?;

    let cfg = AppConfig::load_from_path(&cfg_path).map_err(|err| {
        CliError::config_error(format!("Initial config validation failed: {err}"))
    })?;
    fs::create_dir_all(&cfg.runtime.data_dir)?;
    fs::create_dir_all(&cfg.runtime.log_dir)?;
    if let Some(pid_parent) = cfg.runtime.pid_file.parent() {
        fs::create_dir_all(pid_parent)?;
    }
    fs::create_dir_all(&cfg.database.sqlite.backup_dir)?;
    if cfg.storage.provider == StorageProvider::Local {
        fs::create_dir_all(&cfg.storage.local.root_dir)?;
    }
    fs::create_dir_all(&cfg.storage.local.thumb_cache_dir)?;
    if !cfg.auth.jwt_secret_file.exists() {
        if let Some(parent) = cfg.auth.jwt_secret_file.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut key);
        fs::write(&cfg.auth.jwt_secret_file, hex::encode(key))?;
    }

    let svc = AppService::from_config(cfg)
        .map_err(|err| CliError::config_error(format!("Failed to initialize service: {err}")))?;
    let report = svc
        .storage()
        .migrate()
        .map_err(|err| CliError::config_error(format!("Database migration failed: {err}")))?;

    println!("Initialization complete:");
    println!("  config  : {}", cfg_path.display());
    println!(
        "  sqlite  : {} (schema v{})",
        svc.config().database.sqlite.path.display(),
        report.current_version
    );
    println!(
        "  uploads : {} (provider={})",
        svc.config().storage.local.root_dir.display(),
        svc.blob_store().provider().as_str()
    );
    Ok(())
}

fn cmd_config(action: ConfigAction, config_path: &Path) -> Result<(), CliError> {
    match action {
        ConfigAction::Path => {
            println!("{}", config_path.display());
        }
        ConfigAction::Show => {
            let cfg = load_or_default_config(config_path)?;
            let pretty = cfg
                .to_pretty_toml()
                .map_err(|err| CliError::config_error(format!("Failed to render config: {err}")))?;
            println!("{pretty}");
        }
        ConfigAction::Validate => {
            let cfg = AppConfig::load_from_path(config_path).map_err(|err| {
                CliError::config_error(format!("Config validation failed: {err}"))
            })?;
            println!(
                "Config validation passed: {} (db={:?}, storage={:?}, port={})",
                config_path.display(),
                cfg.database.driver,
                cfg.storage.provider,
                cfg.server.port
            );
        }
    }
    Ok(())
}

async fn cmd_serve(cfg: AppConfig, config_path: PathBuf) -> Result<(), CliError> {
    let _pid_lock = PidLock::acquire(&cfg.runtime.pid_file)
        .map_err(|err| CliError::config_error(format!("Failed to acquire PID lock: {err}")))?;
    let service = AppService::from_config(cfg.clone()).map_err(|err| {
        CliError::config_error(format!("Failed to initialize server service: {err}"))
    })?;
    let migration = service
        .storage()
        .migrate()
        .map_err(|err| CliError::config_error(format!("Database migration failed: {err}")))?;

    let addr: SocketAddr = format!("{}:{}", cfg.server.host, cfg.server.port)
        .parse()
        .map_err(|err| CliError::validation_failed(format!("Invalid bind address: {err}")))?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let router = xplanner_api::build_router(service);

    #[cfg(unix)]
    spawn_sighup_reload_handler(config_path);
    #[cfg(not(unix))]
    let _ = config_path;

    info!(
        address = %addr,
        schema_version = migration.current_version,
        storage_provider = cfg.storage.provider.as_str(),
        "XPlanFlow API server started (without frontend dist/)"
    );

    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;

    info!("XPlanFlow API server graceful shutdown complete");
    Ok(())
}

#[cfg(unix)]
fn spawn_sighup_reload_handler(config_path: PathBuf) {
    tokio::spawn(async move {
        let Ok(mut sighup) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        else {
            warn!("Failed to register SIGHUP handler");
            return;
        };
        while sighup.recv().await.is_some() {
            if !config_path.is_file() {
                info!("Received SIGHUP: keeping default config (file not found)");
                continue;
            }
            match AppConfig::load_from_path(&config_path) {
                Ok(reloaded) => {
                    info!(
                        config = %config_path.display(),
                        log_level = %reloaded.runtime.log_level,
                        storage_provider = reloaded.storage.provider.as_str(),
                        "Received SIGHUP: config re-validation succeeded"
                    );
                }
                Err(err) => {
                    warn!(
                        config = %config_path.display(),
                        error = %err,
                        "Received SIGHUP: config re-validation failed; keeping current runtime config"
                    );
                }
            }
        }
    });
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => { warn!("Received SIGINT: starting server shutdown"); }
        () = terminate => { warn!("Received SIGTERM: starting server shutdown"); }
    }
}

async fn cmd_server(
    action: ServerAction,
    globals: &GlobalOpts,
    config_path: &Path,
) -> Result<(), CliError> {
    match action {
        ServerAction::Init(args) => cmd_init(&args.dir, args.force),
        ServerAction::Serve(args) => {
            run_serve_command(args, globals, config_path.to_path_buf()).await
        }
        ServerAction::Service { action } => cmd_service(action, config_path),
        ServerAction::Db { action } => cmd_db(action, load_or_default_config(config_path)?),
        ServerAction::Admin { action } => cmd_admin(action, load_or_default_config(config_path)?),
        ServerAction::Config { action } => cmd_config(action, config_path),
        ServerAction::GcBlobs(args) => cmd_gc_blobs(args, load_or_default_config(config_path)?),
        daemon_action => cmd_server_daemon(&daemon_action, config_path),
    }
}

fn resolve_max_log_bytes(arg_val: u64) -> u64 {
    if arg_val != DEFAULT_MAX_LOG_BYTES {
        return arg_val;
    }
    env_var_with_fallback("XPLAN_MAX_LOG_BYTES", "XPLANNER_MAX_LOG_BYTES")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(arg_val)
}

#[allow(clippy::too_many_lines)]
fn cmd_server_daemon(action: &ServerAction, config_path: &Path) -> Result<(), CliError> {
    let cfg = load_or_default_config(config_path)?;
    match action {
        ServerAction::Start { max_log_bytes } => {
            if !config_path.is_file() {
                return Err(CliError::config_error(format!(
                    "Config file not found: {}. Run `xplan server init` first.",
                    config_path.display()
                )));
            }
            let rotation = LogRotationConfig {
                max_log_bytes: resolve_max_log_bytes(*max_log_bytes),
                ..LogRotationConfig::default()
            };
            let (pid, log_path) = daemon::start_daemon(
                config_path,
                &cfg.runtime.pid_file,
                &cfg.runtime.log_dir,
                &cfg.server.host,
                cfg.server.port,
                rotation,
            )
            .map_err(|err| CliError::config_error(format!("Failed to start daemon: {err}")))?;
            println!(
                "XPlanFlow daemon started (pid={pid}, url=http://{}:{}, log={})",
                cfg.server.host,
                cfg.server.port,
                log_path.display()
            );
        }
        ServerAction::Stop { force } => {
            let pid = daemon::stop_daemon(
                &cfg.runtime.pid_file,
                *force,
                cfg.server.shutdown_timeout_secs,
            )
            .map_err(|err| CliError::config_error(format!("Failed to stop daemon: {err}")))?;
            println!("XPlanFlow daemon stopped (pid={pid})");
        }
        ServerAction::Restart { max_log_bytes } => {
            if daemon::running_pid(&cfg.runtime.pid_file)
                .map_err(|err| {
                    CliError::config_error(format!("Failed to query daemon status: {err}"))
                })?
                .is_some()
            {
                let _ = daemon::stop_daemon(
                    &cfg.runtime.pid_file,
                    false,
                    cfg.server.shutdown_timeout_secs,
                )
                .map_err(|err| {
                    CliError::config_error(format!("Failed to stop running daemon: {err}"))
                })?;
            }
            let rotation = LogRotationConfig {
                max_log_bytes: resolve_max_log_bytes(*max_log_bytes),
                ..LogRotationConfig::default()
            };
            let (pid, log_path) = daemon::start_daemon(
                config_path,
                &cfg.runtime.pid_file,
                &cfg.runtime.log_dir,
                &cfg.server.host,
                cfg.server.port,
                rotation,
            )
            .map_err(|err| CliError::config_error(format!("Failed to restart daemon: {err}")))?;
            println!(
                "XPlanFlow daemon restarted (pid={pid}, log={})",
                log_path.display()
            );
        }
        ServerAction::Reload { max_log_bytes } => {
            cmd_server_reload(&cfg, config_path, resolve_max_log_bytes(*max_log_bytes))?;
        }
        ServerAction::Status => {
            if let Some(pid) = daemon::running_pid(&cfg.runtime.pid_file).map_err(|err| {
                CliError::config_error(format!("Failed to query daemon status: {err}"))
            })? {
                println!(
                    "RUNNING (pid={pid}, bind={}:{}, db={}, storage={})",
                    cfg.server.host,
                    cfg.server.port,
                    cfg.database.sqlite.path.display(),
                    cfg.storage.provider.as_str()
                );
            } else {
                println!("STOPPED (pid_file={})", cfg.runtime.pid_file.display());
            }
        }
        ServerAction::Logs { lines } => {
            let primary_log = cfg.runtime.log_dir.join("xplanflow-server.log");
            let log_path = if primary_log.is_file() {
                primary_log
            } else {
                let legacy_log = cfg.runtime.log_dir.join("xplanner-server.log");
                if legacy_log.is_file() {
                    legacy_log
                } else {
                    primary_log
                }
            };
            let content = fs::read_to_string(&log_path)?;
            let all: Vec<&str> = content.lines().collect();
            let start = all.len().saturating_sub(*lines);
            for line in &all[start..] {
                println!("{line}");
            }
        }
        ServerAction::Init(_)
        | ServerAction::Serve(_)
        | ServerAction::Service { .. }
        | ServerAction::Db { .. }
        | ServerAction::Admin { .. }
        | ServerAction::Config { .. }
        | ServerAction::GcBlobs(_) => {}
    }
    Ok(())
}

fn cmd_server_reload(
    cfg: &AppConfig,
    config_path: &Path,
    max_log_bytes: u64,
) -> Result<(), CliError> {
    if !config_path.is_file() {
        return Err(CliError::config_error(format!(
            "Config file not found for reload: {}",
            config_path.display()
        )));
    }
    let rotation = LogRotationConfig {
        max_log_bytes,
        ..LogRotationConfig::default()
    };
    match daemon::reload_daemon(
        config_path,
        &cfg.runtime.pid_file,
        &cfg.runtime.log_dir,
        rotation,
    )
    .map_err(|err| CliError::config_error(format!("Failed to reload daemon: {err}")))?
    {
        #[cfg(unix)]
        ReloadOutcome::Signaled { pid, log_rotated } => {
            println!(
                "RELOADED (pid={pid}, config={}, log_rotated={log_rotated})",
                config_path.display()
            );
        }
        #[cfg(not(unix))]
        ReloadOutcome::RestartRequired { pid } => {
            let _ = daemon::stop_daemon(
                &cfg.runtime.pid_file,
                false,
                cfg.server.shutdown_timeout_secs,
            )
            .map_err(|err| CliError::config_error(format!("Failed to stop daemon: {err}")))?;
            let (new_pid, log_path) = daemon::start_daemon(
                config_path,
                &cfg.runtime.pid_file,
                &cfg.runtime.log_dir,
                &cfg.server.host,
                cfg.server.port,
                rotation,
            )
            .map_err(|err| CliError::config_error(format!("Failed to restart daemon: {err}")))?;
            println!(
                "RELOADED via clean restart (old_pid={pid}, new_pid={new_pid}, log={})",
                log_path.display()
            );
        }
    }
    Ok(())
}

fn cmd_service(action: ServiceAction, config_path: &Path) -> Result<(), CliError> {
    let cfg = load_or_default_config(config_path)?;
    match action {
        ServiceAction::Print { target } => {
            let exe = std::env::current_exe()?;
            let abs_cfg =
                fs::canonicalize(config_path).unwrap_or_else(|_| config_path.to_path_buf());
            let abs_log_dir = fs::canonicalize(&cfg.runtime.log_dir)
                .unwrap_or_else(|_| cfg.runtime.log_dir.clone());
            let selected = match target {
                Some(ServiceTarget::Launchd) => "launchd",
                Some(ServiceTarget::Systemd) => "systemd",
                None => {
                    if cfg!(target_os = "macos") {
                        "launchd"
                    } else {
                        "systemd"
                    }
                }
            };
            print!(
                "{}",
                daemon::render_service_template(selected, &exe, &abs_cfg, &abs_log_dir)
            );
        }
    }
    Ok(())
}

fn cmd_db(action: DbAction, cfg: AppConfig) -> Result<(), CliError> {
    match action {
        DbAction::GcBlobs(args) => cmd_gc_blobs(args, cfg),
        other => {
            let svc = AppService::from_config(cfg).map_err(|err| {
                CliError::config_error(format!("Failed to initialize service: {err}"))
            })?;
            match other {
                DbAction::Migrate => {
                    let report = svc.storage().migrate().map_err(|err| {
                        CliError::config_error(format!("Database migration failed: {err}"))
                    })?;
                    println!(
                        "Migration complete: v{} -> v{} (applied: {:?})",
                        report.previous_version, report.current_version, report.applied_versions
                    );
                }
                DbAction::Backup { out } => {
                    svc.storage().backup_to(&out).map_err(|err| {
                        CliError::config_error(format!("Online backup failed: {err}"))
                    })?;
                    println!("Online backup complete: {}", out.display());
                }
                DbAction::Integrity => {
                    let report = svc.storage().integrity_check().map_err(|err| {
                        CliError::config_error(format!("Integrity check failed: {err}"))
                    })?;
                    if report.ok {
                        println!("Integrity check passed: ok");
                    } else {
                        return Err(CliError::invariant_violation(format!(
                            "Integrity errors detected: {:?}",
                            report.messages
                        )));
                    }
                }
                DbAction::GcBlobs(_) => {}
            }
            Ok(())
        }
    }
}

fn cmd_gc_blobs(args: GcBlobsArgs, cfg: AppConfig) -> Result<(), CliError> {
    let grace_duration = match args.grace_days {
        Some(days) => ChronoDuration::days(i64::try_from(days).unwrap_or(3650)),
        None => ChronoDuration::hours(i64::try_from(cfg.storage.orphan_grace_hours).unwrap_or(24)),
    };

    let sqlite_path = cfg.database.sqlite.path.clone();
    let busy_timeout_ms = cfg.database.sqlite.busy_timeout_ms;
    let thumb_cache_dir = cfg.storage.local.thumb_cache_dir.clone();
    let svc = AppService::from_config(cfg)
        .map_err(|err| CliError::config_error(format!("Failed to initialize service: {err}")))?;

    let report = gc_blobs::run_gc_blobs_on_sqlite(
        &sqlite_path,
        busy_timeout_ms,
        svc.blob_store(),
        &GcBlobsOptions {
            grace_duration,
            dry_run: args.dry_run,
            limit: args.limit,
            thumb_cache_dir: Some(thumb_cache_dir),
        },
    )
    .map_err(|err| CliError::config_error(format!("gc-blobs failed: {err}")))?;

    println!(
        "gc-blobs {}: cutoff={}, scanned={}, purged={}, purged_thumbs={}, already_missing={}, failed={}, reclaimed_bytes={}",
        if report.dry_run { "DRY-RUN" } else { "COMPLETED" },
        report.cutoff_utc,
        report.scanned,
        report.purged,
        report.purged_thumbs,
        report.already_missing,
        report.failed,
        report.reclaimed_bytes
    );
    for err in &report.errors {
        eprintln!("  failed: {err}");
    }
    gc_blobs::ensure_no_failures(&report)
        .map_err(|err| CliError::api_error(format!("gc-blobs partial failure: {err}")))?;
    Ok(())
}

fn cmd_admin(action: AdminAction, cfg: AppConfig) -> Result<(), CliError> {
    let svc = AppService::from_config(cfg)
        .map_err(|err| CliError::config_error(format!("Failed to initialize service: {err}")))?;
    svc.storage()
        .migrate()
        .map_err(|err| CliError::config_error(format!("Database migration failed: {err}")))?;

    match action {
        AdminAction::CreateOwner {
            email,
            name,
            password,
            workspace,
        } => {
            let created = svc
                .setup_initial_owner_with_locale(
                    SetupOwnerInput {
                        email,
                        password,
                        display_name: name,
                        workspace_name: workspace,
                        device_label: Some("xplan-cli".to_string()),
                        ip_address: None,
                    },
                    Some("en"),
                )
                .map_err(|err| CliError::api_error(format!("Failed to create owner: {err}")))?;
            println!("Initial owner created:");
            println!("  user_id      : {}", created.user.id);
            println!("  email        : {}", created.user.email);
            if let Some(ws_id) = created.default_workspace_id {
                println!("  workspace_id : {ws_id}");
            }
            println!("  recovery_key : {}", created.recovery_key);
            println!("  [IMPORTANT] This one-line recovery key is shown only once. Store it safely in a password manager.");
        }
        AdminAction::ResetPassword { email, password } => {
            let res = svc
                .admin_reset_password(&email, &password)
                .map_err(|err| CliError::api_error(format!("Failed to reset password: {err}")))?;
            println!("Password and recovery key reset complete (sessions and tokens revoked, public shares paused, pending invites revoked):");
            println!("  email            : {}", res.user.email);
            println!("  new_recovery_key : {}", res.new_recovery_key);
            println!("  [IMPORTANT] Deliver the new one-line recovery key securely to the user.");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clap_command_tree_has_zero_conflicts_and_no_desktop_target_flag() {
        let cmd = Cli::command();
        cmd.clone().debug_assert();

        // CLI-First ADR: --target desktop global flag must NOT exist
        let has_global_target = cmd
            .get_arguments()
            .any(|arg| arg.get_long() == Some("target"));
        assert!(
            !has_global_target,
            "--target global flag must not exist per ADR"
        );
    }

    #[test]
    fn commands_reflection_exposes_all_pillar_commands_and_metadata() {
        let root = Cli::command();
        let catalog = introspect_command_tree(&root);
        assert_eq!(catalog.cli, "xplan");
        assert!(catalog
            .global_flags
            .iter()
            .any(|f| f.long.as_deref() == Some("--json")));
        assert!(catalog
            .global_flags
            .iter()
            .any(|f| f.long.as_deref() == Some("--quiet")));
        assert!(catalog
            .global_flags
            .iter()
            .any(|f| f.long.as_deref() == Some("--profile")));
        assert!(catalog
            .global_flags
            .iter()
            .any(|f| f.long.as_deref() == Some("--workspace")));
        assert!(catalog
            .global_flags
            .iter()
            .any(|f| f.long.as_deref() == Some("--plan")));
        assert!(catalog
            .global_flags
            .iter()
            .any(|f| f.long.as_deref() == Some("--locale")));
        assert!(catalog
            .global_flags
            .iter()
            .any(|f| f.long.as_deref() == Some("--host")));
        assert!(catalog
            .global_flags
            .iter()
            .any(|f| f.long.as_deref() == Some("--client-op-id")));
        assert!(!catalog
            .global_flags
            .iter()
            .any(|f| f.long.as_deref() == Some("--target")));

        let names: Vec<&str> = catalog.commands.iter().map(|c| c.name.as_str()).collect();
        for expected in [
            "login", "logout", "whoami", "auth", "commands", "doctor", "server", "init", "config",
            "serve", "service", "db", "gc-blobs", "admin", "mcp",
        ] {
            assert!(
                names.contains(&expected),
                "missing expected command '{expected}' in catalog: {names:?}"
            );
        }

        // Verify auth rm is flagged destructive
        let auth_cmd = catalog.commands.iter().find(|c| c.name == "auth");
        assert!(auth_cmd.is_some());
        if let Some(auth_cmd) = auth_cmd {
            let rm_cmd = auth_cmd.subcommands.iter().find(|c| c.name == "rm");
            assert!(rm_cmd.is_some_and(|c| c.destructive));
        }

        // Verify server namespace consolidates init/serve/start/stop/restart/reload/status/logs/service
        let server_cmd = catalog.commands.iter().find(|c| c.name == "server");
        assert!(server_cmd.is_some());
        if let Some(server_cmd) = server_cmd {
            let sub_names: Vec<&str> = server_cmd
                .subcommands
                .iter()
                .map(|c| c.name.as_str())
                .collect();
            for expected in [
                "init", "serve", "start", "stop", "restart", "reload", "status", "logs", "service",
            ] {
                assert!(
                    sub_names.contains(&expected),
                    "missing server subcommand '{expected}': {sub_names:?}"
                );
            }
        }
    }

    #[test]
    fn fa_02_backward_compat_and_new_pillar_parsing() {
        let samples: &[&[&str]] = &[
            // FA-02 legacy top-level server ops
            &["xplanner", "init", "--dir", "/tmp/xp", "--force"],
            &["xplanner", "serve", "--host", "0.0.0.0", "--port", "9090"],
            &["xplanner", "gc-blobs", "--dry-run", "--limit", "100"],
            &["xplanner", "service", "print", "--target", "systemd"],
            &["xplanner", "config", "path"],
            &["xplanner", "config", "show"],
            &["xplanner", "config", "validate"],
            &["xplanner", "db", "migrate"],
            &["xplanner", "db", "integrity"],
            &["xplanner", "db", "backup", "--out", "/tmp/xp.db"],
            &["xplanner", "db", "gc-blobs", "--dry-run"],
            &[
                "xplanner",
                "admin",
                "reset-password",
                "--email",
                "a@b.com",
                "--password",
                "secret",
            ],
            &[
                "xplanner",
                "mcp",
                "--api-url",
                "http://127.0.0.1:8787",
                "--allow-write",
            ],
            &["xplanner", "doctor"],
            // Consolidated server namespace
            &["xplanner", "server", "init", "--dir", "/tmp/xp"],
            &[
                "xplanner",
                "server",
                "serve",
                "--host",
                "127.0.0.1",
                "--port",
                "8787",
            ],
            &["xplanner", "server", "start"],
            &["xplanner", "server", "stop", "--force"],
            &["xplanner", "server", "restart"],
            &["xplanner", "server", "reload"],
            &["xplanner", "server", "status"],
            &["xplanner", "server", "logs", "-n", "25"],
            &[
                "xplanner", "server", "service", "print", "--target", "launchd",
            ],
            // New Pillar 1 client CLI commands
            &[
                "xplanner",
                "login",
                "--host",
                "https://plan.corp.example",
                "--profile",
                "work",
                "--no-browser",
                "--admin",
            ],
            &["xplanner", "logout", "--profile", "work", "--local-only"],
            &[
                "xplanner", "-p", "work", "-w", "ws1", "--plan", "p1", "--locale", "en", "-q",
                "whoami",
            ],
            &["xplanner", "commands", "-q"],
            &["xplanner", "auth", "ls", "--json"],
            &["xplanner", "auth", "switch", "work"],
            &["xplanner", "auth", "rm", "work", "--yes"],
            &["xplanner", "auth", "status"],
            &["xplanner", "auth", "sessions"],
            &["xplanner", "auth", "pats", "--client-type", "cli"],
            &["xplanner", "auth", "reauth", "--password", "pw123"],
        ];

        for argv in samples {
            let parsed = Cli::try_parse_from(*argv);
            assert!(
                parsed.is_ok(),
                "failed to parse {argv:?}: {:?}",
                parsed.err()
            );
        }

        // Verify --target desktop is rejected
        let rejected = Cli::try_parse_from(["xplanner", "--target", "desktop", "whoami"]);
        assert!(rejected.is_err());
    }

    #[test]
    fn resolve_config_path_ignores_client_profile_config_but_preserves_legacy_server_config() {
        let dir = tempfile::tempdir().ok();
        assert!(dir.is_some());
        if let Some(dir) = dir {
            let cwd_primary = dir.path().join("xplanflow.toml");
            let cwd_legacy = dir.path().join("xplanner.toml");
            let xdg_dir = dir.path().join("xdg");
            let shared_config = xdg_dir.join("xplanflow").join("config.toml");
            let legacy_shared_config = xdg_dir.join("xplanner").join("config.toml");

            // Case 1: Client profile config at XDG path must NOT be treated as server config
            let mut client_cfg = crate::client_config::ClientConfig::default();
            client_cfg.upsert_profile(
                "default".to_string(),
                crate::client_config::ProfileMeta {
                    api_base_url: "https://app.xplanflow.com".to_string(),
                    ..crate::client_config::ProfileMeta::default()
                },
                true,
            );
            assert!(crate::client_config::save_client_config(&shared_config, &client_cfg).is_ok());

            let resolved_client =
                resolve_config_path_with(None, &cwd_primary, &cwd_legacy, Some(&xdg_dir));
            assert_eq!(resolved_client, cwd_primary);

            // Case 2: Genuine legacy server config at XDG path IS preserved (FA-02)
            assert!(fs::create_dir_all(legacy_shared_config.parent().unwrap_or(&xdg_dir)).is_ok());
            assert!(fs::write(&legacy_shared_config, AppConfig::example_toml()).is_ok());
            let resolved_legacy =
                resolve_config_path_with(None, &cwd_primary, &cwd_legacy, Some(&xdg_dir));
            assert_eq!(resolved_legacy, legacy_shared_config);

            // Case 3: ./xplanner.toml in CWD takes priority over XDG legacy config
            assert!(fs::write(&cwd_legacy, AppConfig::example_toml()).is_ok());
            let resolved_cwd_legacy =
                resolve_config_path_with(None, &cwd_primary, &cwd_legacy, Some(&xdg_dir));
            assert_eq!(resolved_cwd_legacy, cwd_legacy);

            // Case 4: ./xplanflow.toml takes top priority over ./xplanner.toml
            assert!(fs::write(&cwd_primary, AppConfig::example_toml()).is_ok());
            let resolved_cwd_primary =
                resolve_config_path_with(None, &cwd_primary, &cwd_legacy, Some(&xdg_dir));
            assert_eq!(resolved_cwd_primary, cwd_primary);
        }
    }

    #[test]
    fn cmd_gov_commands_metadata_marks_s4_destructive_and_dry_run() {
        let root = Cli::command();
        let catalog = introspect_command_tree(&root);

        let find_cmd = |name: &str| catalog.commands.iter().find(|c| c.name == name);

        for expected in [
            "team",
            "resource",
            "stakeholder",
            "raci",
            "assignment",
            "weekly",
            "snapshot",
            "history",
            "undo",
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
        ] {
            assert!(
                find_cmd(expected).is_some(),
                "missing cmd_gov command '{expected}'"
            );
        }

        // S4 sensitive checks
        assert!(find_cmd("finance").is_some_and(|c| c.s4_sensitive));
        assert!(find_cmd("portfolio").is_some_and(|c| c.s4_sensitive));
        let res_rates =
            find_cmd("resource").and_then(|c| c.subcommands.iter().find(|s| s.name == "rates"));
        assert!(res_rates.is_some_and(|c| c.s4_sensitive));

        // Destructive checks
        assert!(find_cmd("undo").is_some_and(|c| c.destructive));
        let team_rm = find_cmd("team").and_then(|c| c.subcommands.iter().find(|s| s.name == "rm"));
        assert!(team_rm.is_some_and(|c| c.destructive));
        let invite_revoke =
            find_cmd("invite").and_then(|c| c.subcommands.iter().find(|s| s.name == "revoke"));
        assert!(invite_revoke.is_some_and(|c| c.destructive));
        let member_transfer = find_cmd("member").and_then(|c| {
            c.subcommands
                .iter()
                .find(|s| s.name == "transfer-ownership")
        });
        assert!(member_transfer.is_some_and(|c| c.destructive && c.required_scope == "admin"));

        // Dry-run check on raci put
        let raci_put =
            find_cmd("raci").and_then(|c| c.subcommands.iter().find(|s| s.name == "put"));
        assert!(raci_put.is_some_and(|c| c.dry_run_supported));
    }

    #[test]
    fn cmd_gov_org_and_plan_invocations_parse_cleanly() {
        let gov_samples: &[&[&str]] = &[
            &["xplanner", "-w", "ws1", "team", "ls"],
            &[
                "xplanner",
                "-w",
                "ws1",
                "team",
                "members-set",
                "t1",
                "--resource-id",
                "r1",
            ],
            &[
                "xplanner",
                "-w",
                "ws1",
                "resource",
                "rates",
                "set",
                "r1",
                "--monthly-rate",
                "5000000",
            ],
            &[
                "xplanner",
                "--plan",
                "p1",
                "stakeholder",
                "put",
                "--data",
                "[]",
            ],
            &[
                "xplanner",
                "--plan",
                "p1",
                "raci",
                "put",
                "--data",
                "[]",
                "--execute",
            ],
            &["xplanner", "--plan", "p1", "assignment", "ls"],
            &[
                "xplanner",
                "--plan",
                "p1",
                "weekly",
                "draft",
                "get",
                "--status-date",
                "2026-12-18",
            ],
            &["xplanner", "weekly", "guide"],
            &[
                "xplanner", "--plan", "p1", "snapshot", "ls", "--kind", "baseline",
            ],
            &["xplanner", "--plan", "p1", "history", "ls", "--limit", "20"],
            &[
                "xplanner", "--plan", "p1", "undo", "--tx-id", "tx1", "--yes",
            ],
        ];
        for argv in gov_samples {
            let parsed = Cli::try_parse_from(*argv);
            assert!(
                parsed.is_ok(),
                "failed to parse cmd_gov argv {argv:?}: {:?}",
                parsed.err()
            );
        }
    }

    #[test]
    fn cmd_gov_views_admin_and_finance_invocations_parse_cleanly() {
        let gov_samples: &[&[&str]] = &[
            &[
                "xplanner",
                "-w",
                "ws1",
                "my-tasks",
                "--status",
                "in_progress",
            ],
            &["xplanner", "-w", "ws1", "home"],
            &["xplanner", "-w", "ws1", "portfolio"],
            &["xplanner", "-w", "ws1", "global", "docs", "--query", "api"],
            &["xplanner", "-p", "work", "-w", "ws1", "profile", "u-123"],
            &["xplanner", "-w", "ws1", "member", "impact", "u-123"],
            &[
                "xplanner",
                "-w",
                "ws1",
                "member",
                "transfer-ownership",
                "u-2",
                "--reauth-token",
                "tok",
                "--yes",
            ],
            &[
                "xplanner",
                "--plan",
                "p1",
                "member",
                "break-glass",
                "--reason",
                "incident",
            ],
            &["xplanner", "-w", "ws1", "invite", "link", "revoke", "--yes"],
            &[
                "xplanner", "-w", "ws1", "invite", "requests", "approve", "req1", "--role",
                "editor",
            ],
            &[
                "xplanner",
                "-w",
                "ws1",
                "share",
                "transfer",
                "sh1",
                "--owner-user-id",
                "u-2",
            ],
            &["xplanner", "-w", "ws1", "audit", "ls", "--csv"],
            &["xplanner", "--plan", "p1", "finance", "summary"],
            &["xplanner", "--plan", "p1", "finance", "budget", "get"],
            &["xplanner", "--plan", "p1", "finance", "cost-actuals", "ls"],
            &[
                "xplanner",
                "--plan",
                "p1",
                "finance",
                "task-costs",
                "set",
                "--wbs-task-id",
                "w1",
                "--actual-cost",
                "100",
            ],
            &["xplanner", "--plan", "p1", "finance", "solutions", "ls"],
            &[
                "xplanner",
                "--plan",
                "p1",
                "finance",
                "assignment-rates",
                "set",
                "a1",
                "--daily-rate",
                "500000",
            ],
        ];
        for argv in gov_samples {
            let parsed = Cli::try_parse_from(*argv);
            assert!(
                parsed.is_ok(),
                "failed to parse cmd_gov argv {argv:?}: {:?}",
                parsed.err()
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn ergonomics_visible_top_level_taxonomy_is_14_and_grouped_paths_parse() {
        let root = Cli::command();
        let visible_top: Vec<&str> = root
            .get_subcommands()
            .filter(|sub| !sub.is_hide_set() && sub.get_name() != "help")
            .map(clap::Command::get_name)
            .collect();
        assert_eq!(
            visible_top,
            vec![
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
            ]
        );
        assert!(visible_top.len() <= 14);

        let grouped_samples: &[&[&str]] = &[
            &[
                "xplanner",
                "auth",
                "login",
                "--host",
                "https://plan.example",
                "--no-browser",
            ],
            &["xplanner", "auth", "logout", "--local-only"],
            &["xplanner", "auth", "whoami", "-q"],
            &[
                "xplanner",
                "workspace",
                "my-tasks",
                "--status",
                "inProgress",
            ],
            &["xplanner", "workspace", "home"],
            &["xplanner", "workspace", "portfolio"],
            &["xplanner", "workspace", "docs", "--query", "spec"],
            &["xplanner", "workspace", "files"],
            &["xplanner", "workspace", "activity"],
            &["xplanner", "workspace", "profile", "u-1"],
            &["xplanner", "plan", "weekly", "guide"],
            &["xplanner", "plan", "snapshot", "ls"],
            &["xplanner", "plan", "history", "ls", "--limit", "10"],
            &["xplanner", "plan", "undo", "--yes"],
            &["xplanner", "task", "gate", "ls"],
            &["xplanner", "task", "checklist", "ls"],
            &[
                "xplanner",
                "task",
                "assignee",
                "ls",
                "--entity-type",
                "execution_task",
                "--entity-id",
                "t1",
            ],
            &[
                "xplanner",
                "task",
                "label",
                "ls",
                "--entity-type",
                "execution_task",
                "--entity-id",
                "t1",
            ],
            &["xplanner", "task", "comment", "ls", "execution_task", "t1"],
            &["xplanner", "task", "link", "ls"],
            &["xplanner", "record", "intake", "ls"],
            &["xplanner", "doc", "file", "ls"],
            &["xplanner", "org", "team", "ls"],
            &["xplanner", "org", "resource", "rates", "ls"],
            &["xplanner", "org", "stakeholder", "ls"],
            &["xplanner", "org", "raci", "ls"],
            &["xplanner", "org", "assignment", "ls"],
            &["xplanner", "org", "member", "ls"],
            &["xplanner", "org", "invite", "ls"],
            &["xplanner", "org", "share", "ls"],
            &["xplanner", "org", "audit", "ls"],
            &["xplanner", "org", "finance", "summary"],
            &[
                "xplanner",
                "search",
                "\u{C8FC}\u{AC04}\u{BCF4}\u{ACE0}",
                "--limit",
                "5",
            ],
            &["xplanner", "schema", "org", "finance", "summary"],
            &[
                "xplanner",
                "api",
                "POST",
                "/plans/p1/tasks",
                "--data",
                "{}",
                "--query",
                "dryRun=true",
                "--header",
                "X-Test: 1",
                "--yes",
            ],
            &["xplanner", "commands", "--full", "-q"],
            &["xplanner", "server", "db", "integrity"],
            &["xplanner", "server", "config", "validate"],
            &["xplanner", "server", "gc-blobs", "--dry-run"],
            &[
                "xplanner",
                "server",
                "admin",
                "reset-password",
                "--email",
                "a@b.com",
                "--password",
                "pw",
            ],
        ];
        for argv in grouped_samples {
            let parsed = Cli::try_parse_from(*argv);
            assert!(
                parsed.is_ok(),
                "failed to parse grouped argv {argv:?}: {:?}",
                parsed.err()
            );
        }
    }

    #[test]
    fn search_schema_and_compact_catalog_stay_within_token_budgets() {
        let root = Cli::command();

        let compact = introspect_compact_catalog(&root);
        let compact_bytes = serde_json::to_vec(&compact).map_or(0, |v| v.len());
        let full = introspect_command_tree(&root);
        let full_bytes = serde_json::to_vec(&full).map_or(0, |v| v.len());
        assert_eq!(compact.mode, "compact");
        assert!(
            compact_bytes < 15_000,
            "compact catalog too large: {compact_bytes} bytes"
        );
        assert!(
            full_bytes > 50_000,
            "full catalog unexpectedly small: {full_bytes} bytes"
        );

        let weekly_res =
            crate::commands_meta::search_commands(&root, "\u{C8FC}\u{AC04}\u{BCF4}\u{ACE0}", 5);
        let weekly_bytes = serde_json::to_vec(&weekly_res).map_or(0, |v| v.len());
        assert!(
            weekly_bytes < 2048,
            "search payload too large: {weekly_bytes}"
        );
        assert!(weekly_res
            .matches
            .iter()
            .any(|m| m.path.contains("plan weekly")));

        let create_task_res = crate::commands_meta::search_commands(&root, "create task", 5);
        let create_task_bytes = serde_json::to_vec(&create_task_res).map_or(0, |v| v.len());
        assert!(create_task_bytes < 2048);
        assert_eq!(
            create_task_res.matches.first().map(|m| m.path.as_str()),
            Some("xplan task create")
        );

        let wbs_schema = crate::commands_meta::introspect_single_command_schema(
            &root,
            &["wbs".to_string(), "import".to_string()],
        );
        assert!(wbs_schema.is_ok());
        if let Ok(schema) = wbs_schema {
            let schema_bytes = serde_json::to_vec(&schema).map_or(0, |v| v.len());
            assert!(
                schema_bytes < 4096,
                "schema payload too large: {schema_bytes}"
            );
            assert!(schema.policy.dry_run_supported);
            assert!(schema
                .flags
                .iter()
                .any(|f| f.long.as_deref() == Some("--execute")));
        }

        // Hidden alias resolves cleanly to canonical path
        let alias_schema = crate::commands_meta::introspect_single_command_schema(
            &root,
            &["finance".to_string(), "summary".to_string()],
        );
        assert!(alias_schema.is_ok());
        if let Ok(schema) = alias_schema {
            assert_eq!(schema.canonical_path, "xplan org finance summary");
            assert!(schema.alias_resolved);
            assert!(schema.policy.s4_sensitive);
        }

        let missing = crate::commands_meta::introspect_single_command_schema(
            &root,
            &["no-such-cmd".to_string()],
        );
        assert_eq!(
            missing.err().map(|e| e.code),
            Some(crate::protocol::ErrorCode::NotFound)
        );
    }

    fn assert_command_tree_no_hangul(cmd: &crate::commands_meta::CommandMeta) {
        assert!(
            !crate::protocol::contains_hangul(&cmd.about),
            "INV-CLI-EN violation in command '{}' about: {}",
            cmd.path,
            cmd.about
        );
        for flag in &cmd.flags {
            assert!(
                !crate::protocol::contains_hangul(&flag.about),
                "INV-CLI-EN violation in flag '{}' of '{}': {}",
                flag.name,
                cmd.path,
                flag.about
            );
        }
        for pos in &cmd.positionals {
            assert!(
                !crate::protocol::contains_hangul(&pos.about),
                "INV-CLI-EN violation in positional '{}' of '{}': {}",
                pos.name,
                cmd.path,
                pos.about
            );
        }
        for sub in &cmd.subcommands {
            assert_command_tree_no_hangul(sub);
        }
    }

    #[test]
    fn inv_cli_en_core_command_tree_and_root_help_contain_zero_hangul() {
        let root = Cli::command();
        if let Some(about) = root.get_about() {
            let text = about.to_string();
            assert!(
                !crate::protocol::contains_hangul(&text),
                "INV-CLI-EN violation in root about: {text}"
            );
        }

        let catalog = introspect_command_tree(&root);
        for flag in &catalog.global_flags {
            assert!(
                !crate::protocol::contains_hangul(&flag.about),
                "INV-CLI-EN violation in global flag '{}': {}",
                flag.name,
                flag.about
            );
        }

        // Every top-level command description defined in main.rs must be English-only
        for cmd in &catalog.commands {
            assert!(
                !crate::protocol::contains_hangul(&cmd.about),
                "INV-CLI-EN violation in top-level command '{}' about: {}",
                cmd.name,
                cmd.about
            );
        }

        // Recursively verify all core-owned subtrees (including flags, positionals, and nested subcommands)
        let owned_roots = [
            "auth", "search", "schema", "api", "doctor", "server", "login", "logout", "whoami",
            "commands", "init", "config", "serve", "service", "db", "gc-blobs", "admin", "mcp",
        ];
        for name in owned_roots {
            let cmd = catalog.commands.iter().find(|c| c.name == name);
            assert!(cmd.is_some(), "missing expected owned command '{name}'");
            if let Some(cmd) = cmd {
                assert_command_tree_no_hangul(cmd);
            }
        }

        // Korean search query must still match canonical commands while emitting English hints and metadata
        let ko_login = crate::commands_meta::search_commands(&root, "\u{B85C}\u{ADF8}\u{C778}", 5);
        assert!(ko_login
            .matches
            .iter()
            .any(|m| m.path == "xplan auth login"));
        assert!(!crate::protocol::contains_hangul(ko_login.hint));
        for m in &ko_login.matches {
            assert!(
                !crate::protocol::contains_hangul(&m.about),
                "INV-CLI-EN violation in search match '{}' about: {}",
                m.path,
                m.about
            );
        }
    }

    const SCHEMA_ENUM_CASES: &[(&[&str], &str, &[&str])] = &[
        (
            &["org", "resource", "create"],
            "--employment-type",
            &["permanent", "freelance", "contract", "partner"],
        ),
        (
            &["org", "resource", "patch"],
            "--employment-type",
            &["permanent", "freelance", "contract", "partner"],
        ),
        (
            &["org", "resource", "create"],
            "--grade",
            &["principal", "senior", "mid", "junior", "specialist"],
        ),
        (
            &["plan", "create"],
            "--visibility",
            &["workspace", "private"],
        ),
        (
            &["plan", "patch"],
            "--visibility",
            &["workspace", "private"],
        ),
        (
            &["plan", "patch"],
            "--lifecycle",
            &["active", "done", "archived", "trashed"],
        ),
        (
            &["org", "finance", "solutions", "create"],
            "--category",
            &["software", "saas", "cloud", "hardware", "license"],
        ),
        (
            &["org", "finance", "solutions", "create"],
            "--billing-cycle",
            &["once", "monthly", "yearly"],
        ),
        (
            &["org", "finance", "solutions", "create"],
            "--status",
            &["planned", "contracted", "active", "terminated"],
        ),
        (
            &["org", "assignment", "create"],
            "--access-role",
            &["admin", "pm", "pl", "member", "viewer"],
        ),
        (
            &["task", "create"],
            "--status",
            &["notStarted", "inProgress", "blocked", "done"],
        ),
        (
            &["task", "patch"],
            "--priority",
            &["urgent", "important", "medium", "low"],
        ),
        (
            &["plan", "snapshot", "create"],
            "--kind",
            &["baseline", "checkpoint", "weekly_closed"],
        ),
        (
            &["doc", "file", "download"],
            "--variant",
            &["original", "thumb"],
        ),
        (
            &["doc", "file", "download"],
            "--width",
            &["160", "320", "480", "640", "960", "1280"],
        ),
        (
            &["doc", "file", "download"],
            "--fit",
            &["scale-down", "cover"],
        ),
        (
            &["doc", "file", "download"],
            "--mode",
            &["stream", "redirect", "json"],
        ),
        (&["wbs", "dep", "add"], "--type", &["FS", "SS", "FF", "SF"]),
        (
            &["task", "gate", "patch"],
            "--status",
            &["unverified", "ready", "passed", "failed"],
        ),
    ];

    #[test]
    fn schema_exposes_exact_possible_values_for_all_constrained_enum_flags() {
        let root = Cli::command();
        for &(path, flag_long, expected) in SCHEMA_ENUM_CASES {
            let tokens: Vec<String> = path.iter().map(|s| (*s).to_string()).collect();
            let schema = crate::commands_meta::introspect_single_command_schema(&root, &tokens);
            assert!(schema.is_ok(), "schema lookup failed for {path:?}");
            if let Ok(schema) = schema {
                let flag = schema
                    .flags
                    .iter()
                    .find(|f| f.long.as_deref() == Some(flag_long));
                assert!(
                    flag.is_some(),
                    "flag '{flag_long}' missing from schema for {path:?}"
                );
                if let Some(flag) = flag {
                    let actual: Vec<&str> =
                        flag.possible_values.iter().map(String::as_str).collect();
                    assert_eq!(
                        actual, expected,
                        "possibleValues mismatch for {path:?} {flag_long}"
                    );
                }
            }
        }
    }
}
