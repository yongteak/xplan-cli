//! Agent self-discovery module powered by Clap AST reflection:
//! `xplan search`, `xplan schema`, and `xplan commands [--full]` (`BL-CLI-009`, `BL-CLI-023`).
//!
//! Two-stage low-token agent discovery:
//! - `xplan search <query> [--limit 5]`: offline intent search (target < 1.5 KB)
//! - `xplan schema <command-path...>`: single-command flags and safety policy (target < 3 KB)
//! - `xplan commands [-q]`: compact canonical command index (target < 12 KB)
//! - `xplan commands --full [-q]`: full expanded AST including flags and hidden compatibility aliases

use std::collections::HashSet;
use std::fmt::Write as _;

use clap::{Arg, ArgAction, Args, Command};
use serde::Serialize;
use serde_json::Value;

use crate::protocol::CliError;

/// Arguments for `xplan commands [--full]`.
#[derive(Debug, Clone, Copy, Args)]
pub(crate) struct CommandsArgs {
    /// Print the expanded AST catalog including all flags and hidden compatibility aliases
    #[arg(long, default_value_t = false)]
    pub(crate) full: bool,
}

/// Arguments for `xplan search <query> [--limit 5]`.
#[derive(Debug, Clone, Args)]
pub(crate) struct SearchArgs {
    /// Natural-language intent or command keywords (e.g. "weekly report", "create task", "finance")
    pub(crate) query: String,
    /// Maximum number of matching commands to return (default 5, range 1..=20)
    #[arg(long, default_value_t = 5)]
    pub(crate) limit: usize,
}

/// Arguments for `xplan schema <command-path...>`.
#[derive(Debug, Clone, Args)]
pub(crate) struct SchemaArgs {
    /// Command path to inspect (e.g. `wbs import`, `org finance summary`)
    #[arg(required = true, num_args = 1..)]
    pub(crate) command_path: Vec<String>,
}

/// Top-level output schema for `xplan commands --full`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CommandCatalog {
    pub(crate) cli: String,
    pub(crate) version: String,
    pub(crate) protocol_version: &'static str,
    pub(crate) global_flags: Vec<FlagMeta>,
    pub(crate) commands: Vec<CommandMeta>,
}

/// Flag or option metadata.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FlagMeta {
    pub(crate) name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) long: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) short: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) env: Option<String>,
    pub(crate) required: bool,
    pub(crate) takes_value: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) value_name: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) possible_values: Vec<String>,
    pub(crate) about: String,
}

/// Positional argument metadata.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PositionalMeta {
    pub(crate) name: String,
    pub(crate) required: bool,
    pub(crate) about: String,
}

/// Subcommand tree node metadata for the `--full` catalog.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
#[expect(
    clippy::struct_excessive_bools,
    reason = "schema fields for agent command discovery (hidden, dryRunSupported, destructive, s4Sensitive)"
)]
pub(crate) struct CommandMeta {
    pub(crate) name: String,
    pub(crate) path: String,
    pub(crate) about: String,
    pub(crate) hidden: bool,
    pub(crate) flags: Vec<FlagMeta>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) positionals: Vec<PositionalMeta>,
    pub(crate) dry_run_supported: bool,
    pub(crate) destructive: bool,
    pub(crate) required_scope: &'static str,
    pub(crate) s4_sensitive: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) subcommands: Vec<CommandMeta>,
}

/// Safety policy metadata per command.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CommandPolicy {
    pub(crate) dry_run_supported: bool,
    pub(crate) destructive: bool,
    pub(crate) required_scope: &'static str,
    pub(crate) s4_sensitive: bool,
}

/// Compact policy summary omitting `false` flags to minimize token usage.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CompactPolicy {
    pub(crate) required_scope: &'static str,
    #[serde(skip_serializing_if = "is_false")]
    pub(crate) dry_run_supported: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub(crate) destructive: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub(crate) s4_sensitive: bool,
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde skip_serializing_if requires &bool signature"
)]
fn is_false(value: &bool) -> bool {
    !*value
}

impl From<CommandPolicy> for CompactPolicy {
    fn from(value: CommandPolicy) -> Self {
        Self {
            required_scope: value.required_scope,
            dry_run_supported: value.dry_run_supported,
            destructive: value.destructive,
            s4_sensitive: value.s4_sensitive,
        }
    }
}

/// Compact global flag summary.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CompactGlobalFlag {
    pub(crate) name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) long: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) short: Option<String>,
}

/// Compact subcommand summary for default `xplan commands` output.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CompactSubcommand {
    pub(crate) name: String,
    pub(crate) about: String,
    pub(crate) policy: CompactPolicy,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) subcommands: Vec<String>,
}

/// Compact top-level command group summary for default `xplan commands` output.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CompactCommandGroup {
    pub(crate) name: String,
    pub(crate) about: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) subcommands: Vec<CompactSubcommand>,
}

/// Compact catalog schema for default `xplan commands [-q]` output (target < 12 KB).
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CompactCommandCatalog {
    pub(crate) cli: String,
    pub(crate) version: String,
    pub(crate) protocol_version: &'static str,
    pub(crate) mode: &'static str,
    pub(crate) total_commands: usize,
    pub(crate) global_flags: Vec<CompactGlobalFlag>,
    pub(crate) commands: Vec<CompactCommandGroup>,
    pub(crate) hint: &'static str,
}

/// Single command match returned by `xplan search`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SearchMatch {
    pub(crate) path: String,
    pub(crate) about: String,
    pub(crate) required_scope: &'static str,
    pub(crate) dry_run_supported: bool,
    pub(crate) destructive: bool,
    pub(crate) s4_sensitive: bool,
    pub(crate) score: u32,
}

/// Response schema for `xplan search`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SearchResponse {
    pub(crate) query: String,
    pub(crate) limit: usize,
    pub(crate) total_matched: usize,
    pub(crate) matches: Vec<SearchMatch>,
    pub(crate) hint: &'static str,
}

/// Shallow child subcommand summary for `xplan schema`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SchemaChildSummary {
    pub(crate) name: String,
    pub(crate) path: String,
    pub(crate) about: String,
}

/// Response schema for `xplan schema <command-path...>`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CommandSchema {
    pub(crate) path: String,
    pub(crate) canonical_path: String,
    #[serde(skip_serializing_if = "is_false")]
    pub(crate) alias_resolved: bool,
    pub(crate) about: String,
    pub(crate) usage: String,
    pub(crate) policy: CommandPolicy,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) positionals: Vec<PositionalMeta>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) flags: Vec<FlagMeta>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) subcommands: Vec<SchemaChildSummary>,
}

/// Reflects the full `CommandCatalog` from the root `clap::Command` (`--full` and tests).
pub(crate) fn introspect_command_tree(root: &Command) -> CommandCatalog {
    let cli_name = root.get_name().to_string();
    let version = root
        .get_version()
        .unwrap_or(env!("CARGO_PKG_VERSION"))
        .to_string();

    let global_flags = root
        .get_arguments()
        .filter(|arg| arg.is_global_set() && !is_builtin_help_or_version(arg))
        .map(extract_flag_meta)
        .collect();

    let commands = root
        .get_subcommands()
        .filter(|sub| sub.get_name() != "help")
        .map(|sub| extract_command_meta(sub, &cli_name))
        .collect();

    CommandCatalog {
        cli: cli_name,
        version,
        protocol_version: "1",
        global_flags,
        commands,
    }
}

/// Reflects a compact catalog of visible canonical commands (`xplan commands -q` default).
pub(crate) fn introspect_compact_catalog(root: &Command) -> CompactCommandCatalog {
    let cli_name = root.get_name().to_string();
    let version = root
        .get_version()
        .unwrap_or(env!("CARGO_PKG_VERSION"))
        .to_string();

    let global_flags = root
        .get_arguments()
        .filter(|arg| arg.is_global_set() && !is_builtin_help_or_version(arg))
        .map(|arg| CompactGlobalFlag {
            name: arg.get_id().as_str().to_string(),
            long: arg.get_long().map(|l| format!("--{l}")),
            short: arg.get_short().map(|s| format!("-{s}")),
        })
        .collect();

    let mut total_commands = 0usize;
    let mut groups = Vec::new();

    for top in root
        .get_subcommands()
        .filter(|sub| sub.get_name() != "help" && !sub.is_hide_set())
    {
        let top_name = top.get_name().to_string();
        total_commands += count_canonical_leaves(top);

        let mut subs = Vec::new();
        for child in top
            .get_subcommands()
            .filter(|sub| sub.get_name() != "help" && !sub.is_hide_set())
        {
            let child_name = child.get_name().to_string();
            let rel_path = format!("{top_name} {child_name}");
            let policy = resolve_command_policy(&rel_path, child);
            let grandchildren: Vec<String> = child
                .get_subcommands()
                .filter(|g| g.get_name() != "help" && !g.is_hide_set())
                .map(|g| g.get_name().to_string())
                .collect();

            subs.push(CompactSubcommand {
                name: child_name,
                about: truncate_compact_about(
                    child.get_about().map(ToString::to_string).as_deref(),
                ),
                policy: CompactPolicy::from(policy),
                subcommands: grandchildren,
            });
        }

        groups.push(CompactCommandGroup {
            name: top_name,
            about: truncate_compact_about(top.get_about().map(ToString::to_string).as_deref()),
            subcommands: subs,
        });
    }

    CompactCommandCatalog {
        cli: cli_name,
        version,
        protocol_version: "1",
        mode: "compact",
        total_commands,
        global_flags,
        commands: groups,
        hint: "Use `xplan search <query>` or `xplan schema <command-path>` to inspect detailed flags (pass `--full` for the complete AST)",
    }
}

fn count_canonical_leaves(cmd: &Command) -> usize {
    let visible_children: Vec<&Command> = cmd
        .get_subcommands()
        .filter(|sub| sub.get_name() != "help" && !sub.is_hide_set())
        .collect();
    if visible_children.is_empty() {
        1
    } else {
        visible_children
            .into_iter()
            .map(count_canonical_leaves)
            .sum()
    }
}

fn summarize_about(raw: Option<&str>) -> String {
    let text = raw.unwrap_or("").trim();
    if text.is_empty() {
        return String::new();
    }
    let first_line = text.lines().next().unwrap_or(text).trim();
    // Strip trailing parenthetical endpoint notes such as ` (GET /api/v2/...)` to keep payloads compact
    let base = first_line
        .find(" (")
        .map_or(first_line, |idx| first_line[..idx].trim());
    base.to_string()
}

fn truncate_compact_about(raw: Option<&str>) -> String {
    let base = summarize_about(raw);
    let max_chars = if base.is_ascii() { 40 } else { 24 };
    if base.chars().count() <= max_chars {
        base
    } else {
        let mut cut: String = base.chars().take(max_chars).collect();
        while cut.ends_with(' ') || cut.ends_with(',') {
            cut.pop();
        }
        cut.push_str("...");
        cut
    }
}

/// Offline executor for `xplan search <query> [--limit 5]`.
pub(crate) fn execute_search(
    root: &Command,
    args: &SearchArgs,
) -> Result<(Value, String), CliError> {
    let query_trimmed = args.query.trim();
    if query_trimmed.is_empty() {
        return Err(CliError::validation_failed("Search query cannot be empty")
            .with_hint(r#"Example: xplan search "weekly report" or xplan search "create task""#));
    }
    let limit = args.limit.clamp(1, 20);
    let response = search_commands(root, query_trimmed, limit);
    let payload = serde_json::to_value(&response)
        .map_err(|err| CliError::api_error(format!("Failed to serialize search results: {err}")))?;
    let human = format_search_human(&response);
    Ok((payload, human))
}

struct SearchIndexEntry {
    rel_path: String,
    full_path: String,
    segments: Vec<String>,
    about: String,
    about_lower: String,
    child_names: Vec<String>,
    is_leaf: bool,
    policy: CommandPolicy,
}

/// Searches the offline Clap AST command index and returns the top `limit` matches.
pub(crate) fn search_commands(root: &Command, query: &str, limit: usize) -> SearchResponse {
    let cli_name = root.get_name();
    let mut entries = Vec::new();
    collect_canonical_entries(root, cli_name, "", &mut entries);

    let normalized_query = query.trim().to_ascii_lowercase();
    let query_tokens = tokenize(query);
    let expanded_synonyms = expand_synonyms(&query_tokens);

    let mut scored: Vec<(u32, usize, SearchMatch)> = Vec::new();
    for entry in &entries {
        let score = score_entry(entry, &normalized_query, &query_tokens, &expanded_synonyms);
        if score > 0 {
            scored.push((
                score,
                entry.segments.len(),
                SearchMatch {
                    path: entry.full_path.clone(),
                    about: entry.about.clone(),
                    required_scope: entry.policy.required_scope,
                    dry_run_supported: entry.policy.dry_run_supported,
                    destructive: entry.policy.destructive,
                    s4_sensitive: entry.policy.s4_sensitive,
                    score,
                },
            ));
        }
    }

    scored.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.path.cmp(&b.2.path))
    });
    let total_matched = scored.len();
    let matches: Vec<SearchMatch> = scored.into_iter().take(limit).map(|(_, _, m)| m).collect();

    SearchResponse {
        query: query.to_string(),
        limit,
        total_matched,
        matches,
        hint: "Run `xplan schema <path>` to inspect command flags and safety policy",
    }
}

fn collect_canonical_entries(
    cmd: &Command,
    cli_name: &str,
    rel_prefix: &str,
    out: &mut Vec<SearchIndexEntry>,
) {
    for sub in cmd
        .get_subcommands()
        .filter(|s| s.get_name() != "help" && !s.is_hide_set())
    {
        let name = sub.get_name();
        let rel_path = if rel_prefix.is_empty() {
            name.to_string()
        } else {
            format!("{rel_prefix} {name}")
        };
        let full_path = format!("{cli_name} {rel_path}");
        let child_names: Vec<String> = sub
            .get_subcommands()
            .filter(|c| c.get_name() != "help" && !c.is_hide_set())
            .map(|c| c.get_name().to_string())
            .collect();
        let about = summarize_about(sub.get_about().map(ToString::to_string).as_deref());
        let policy = resolve_command_policy(&rel_path, sub);

        out.push(SearchIndexEntry {
            segments: rel_path.split(' ').map(str::to_string).collect(),
            about_lower: about.to_lowercase(),
            is_leaf: child_names.is_empty(),
            rel_path: rel_path.clone(),
            full_path,
            about,
            child_names,
            policy,
        });

        collect_canonical_entries(sub, cli_name, &rel_path, out);
    }
}

fn tokenize(input: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for part in input.split(|c: char| {
        c.is_whitespace() || matches!(c, '-' | '_' | '/' | '.' | ',' | ':' | ';' | '(' | ')')
    }) {
        let lower = part.trim().to_lowercase();
        if !lower.is_empty() && seen.insert(lower.clone()) {
            out.push(lower);
        }
    }
    out
}

fn expand_synonyms(tokens: &[String]) -> Vec<String> {
    let mut seen: HashSet<&str> = tokens.iter().map(String::as_str).collect();
    let mut out = Vec::new();
    for tok in tokens {
        for &syn in synonyms_for_token(tok) {
            if seen.insert(syn) {
                out.push(syn.to_string());
            }
        }
    }
    out
}

fn synonyms_for_token(token: &str) -> &'static [&'static str] {
    match token {
        "주간보고" | "주간" | "주보" | "리포트" | "보고서" | "report" => {
            &["weekly", "draft", "close", "closed"]
        }
        "재무" | "예산" | "원가" | "비용" | "단가" | "금액" | "budget" | "cost" | "rate" => {
            &[
                "finance",
                "budget",
                "cost-actuals",
                "task-costs",
                "rates",
                "solutions",
                "summary",
            ]
        }
        "일정" | "공정" | "간트" | "선후행" | "의존성" | "schedule" | "gantt" | "dependency" => {
            &["wbs", "dep", "move", "import", "release-constraints"]
        }
        "작업" | "태스크" | "할일" | "칸반" | "todo" | "work" => {
            &["task", "wbs", "my-tasks", "checklist"]
        }
        "생성" | "만들기" | "추가" | "등록" | "신규" | "new" | "add" => {
            &["create", "add"]
        }
        "수정" | "변경" | "편집" | "업데이트" | "update" | "edit" => {
            &["patch", "set", "put"]
        }
        "삭제" | "제거" | "폐기" | "delete" | "remove" => &["rm", "purge", "revoke", "trash"],
        "목록" | "조회" | "리스트" | "보기" | "list" | "show" | "view" => {
            &["ls", "get", "summary"]
        }
        "파일" | "첨부" | "업로드" | "다운로드" | "attachment" => {
            &["file", "files", "upload", "download"]
        }
        "문서" | "회의록" | "메모" | "document" | "meeting" | "memo" => &["doc", "docs"],
        "초대" | "링크" | "공유" | "invitation" => &["invite", "share", "link"],
        "권한" | "멤버" | "사용자" | "구성원" | "소유권" | "role" | "user" => {
            &["member", "profile", "team", "stakeholder"]
        }
        "로그인" | "인증" | "토큰" | "세션" | "키링" | "로그아웃" | "signin" | "token" => {
            &[
                "auth", "login", "logout", "whoami", "pats", "sessions", "status",
            ]
        }
        "되돌리기" | "복구" | "취소" | "이력" | "스냅샷" | "기준선" | "rollback" | "baseline" => {
            &["undo", "history", "snapshot", "restore"]
        }
        "리스크" | "이슈" | "결정" | "정책" | "요구사항" | "접수" | "raid" | "risk" | "issue"
        | "decision" => &["record", "intake", "raise-issue", "supersede"],
        "검수" | "게이트" | "체크리스트" | "qa" => &["gate", "checklist"],
        "댓글" | "코멘트" | "담당자" | "라벨" | "태그" | "tag" => {
            &["comment", "assignee", "label"]
        }
        "팀" | "인력" | "리소스" | "배정" | "이해관계자" | "책임" | "organization" => {
            &[
                "org",
                "team",
                "resource",
                "assignment",
                "stakeholder",
                "raci",
            ]
        }
        "감사" | "로그" | "보안" | "audit" => &["audit", "logs"],
        "서버" | "데몬" | "백업" | "마이그레이션" | "설정" | "진단" | "daemon" | "backup"
        | "migrate" => &["server", "db", "config", "admin", "doctor"],
        "워크스페이스" | "홈" | "포트폴리오" | "브리프" | "요약" | "brief" => {
            &["workspace", "home", "portfolio", "plan", "brief"]
        }
        "호출" | "원시" | "http" | "rest" | "endpoint" => &["api"],
        "가이드" | "스키마" | "검색" | "help" => &["guide", "schema", "search"],
        _ => &[],
    }
}

fn score_entry(
    entry: &SearchIndexEntry,
    normalized_query: &str,
    query_tokens: &[String],
    synonym_tokens: &[String],
) -> u32 {
    let mut score = 0u32;
    let stripped_query = normalized_query
        .strip_prefix("xplan ")
        .or_else(|| normalized_query.strip_prefix("xplanflow "))
        .or_else(|| normalized_query.strip_prefix("xplanner "))
        .unwrap_or(normalized_query);

    if entry.rel_path == stripped_query {
        score += 120;
    } else if !stripped_query.is_empty() && entry.rel_path.contains(stripped_query) {
        score += 40;
    }

    let mut matched_original = 0u32;
    for tok in query_tokens {
        let mut tok_score = 0u32;
        if entry.segments.iter().any(|seg| seg == tok) {
            tok_score += 28;
        } else if entry
            .segments
            .iter()
            .any(|seg| seg.starts_with(tok) || seg.contains(tok))
        {
            tok_score += 16;
        }
        if entry.about_lower.contains(tok.as_str()) {
            tok_score += 14;
        }
        if entry
            .child_names
            .iter()
            .any(|c| c == tok || c.contains(tok))
        {
            tok_score += 6;
        }
        if tok_score > 0 {
            matched_original += 1;
            score += tok_score;
        }
    }

    for syn in synonym_tokens {
        if entry.segments.iter().any(|seg| seg == syn) {
            score += 18;
        } else if entry.segments.iter().any(|seg| seg.contains(syn)) {
            score += 9;
        } else if entry.about_lower.contains(syn.as_str()) {
            score += 5;
        }
    }

    if score == 0 {
        return 0;
    }

    // Boost leaf commands that match every original token in multi-token queries
    if query_tokens.len() > 1 {
        if matched_original as usize == query_tokens.len() {
            score += 20;
            if entry.segments.len() == query_tokens.len() {
                score += 12;
            }
        }
        if entry.is_leaf {
            score += 6;
        }
    } else if entry.segments.len() <= 2 {
        score += 4;
    }

    score
}

/// Offline executor for `xplan schema <command-path...>`.
pub(crate) fn execute_schema(
    root: &Command,
    args: &SchemaArgs,
) -> Result<(Value, String), CliError> {
    let schema = introspect_single_command_schema(root, &args.command_path)?;
    let payload = serde_json::to_value(&schema)
        .map_err(|err| CliError::api_error(format!("Failed to serialize command schema: {err}")))?;
    let human = format_schema_human(&schema);
    Ok((payload, human))
}

/// Looks up a single command path (including hidden aliases) in the AST and returns `CommandSchema`.
pub(crate) fn introspect_single_command_schema(
    root: &Command,
    raw_tokens: &[String],
) -> Result<CommandSchema, CliError> {
    let mut tokens: Vec<String> = raw_tokens
        .iter()
        .flat_map(|s| s.split_whitespace())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    if matches!(
        tokens.first().map(String::as_str),
        Some("xplan" | "xplanflow" | "xplanner")
    ) {
        tokens.remove(0);
    }

    if tokens.is_empty() {
        return Err(CliError::validation_failed("Command path cannot be empty")
            .with_hint("Example: xplan schema wbs import or xplan schema org finance summary"));
    }

    let requested_rel = tokens.join(" ");
    let canonical_tokens = map_alias_to_canonical_tokens(&tokens);
    let canonical_rel = canonical_tokens.join(" ");
    let alias_resolved = canonical_tokens != tokens;

    // Prefer canonical path; fall back to direct lookup (e.g. hidden `commands`, `mcp`)
    let (resolved_cmd, effective_rel) = find_subcommand_by_tokens(root, &canonical_tokens)
        .map(|cmd| (cmd, canonical_rel.clone()))
        .or_else(|| {
            find_subcommand_by_tokens(root, &tokens).map(|cmd| (cmd, requested_rel.clone()))
        })
        .ok_or_else(|| {
            CliError::not_found(format!("Command 'xplan {requested_rel}' not found"))
                .with_hint("Run `xplan search <keyword>` to find available commands")
        })?;

    let mut flags = Vec::new();
    let mut positionals = Vec::new();
    for arg in resolved_cmd.get_arguments() {
        if is_builtin_help_or_version(arg) || arg.is_global_set() {
            continue;
        }
        if arg.is_positional() {
            positionals.push(extract_positional_meta(arg));
        } else {
            flags.push(extract_flag_meta(arg));
        }
    }

    let policy = resolve_command_policy(&effective_rel, resolved_cmd);
    let canonical_path = format!("xplan {effective_rel}");
    let path = format!("xplan {requested_rel}");

    let subcommands: Vec<SchemaChildSummary> = resolved_cmd
        .get_subcommands()
        .filter(|sub| sub.get_name() != "help" && !sub.is_hide_set())
        .map(|sub| SchemaChildSummary {
            name: sub.get_name().to_string(),
            path: format!("{canonical_path} {}", sub.get_name()),
            about: summarize_about(sub.get_about().map(ToString::to_string).as_deref()),
        })
        .collect();

    let usage = build_usage_line(
        &canonical_path,
        &positionals,
        !flags.is_empty(),
        !subcommands.is_empty(),
    );

    Ok(CommandSchema {
        path,
        canonical_path,
        alias_resolved,
        about: resolved_cmd
            .get_about()
            .map(ToString::to_string)
            .unwrap_or_default(),
        usage,
        policy,
        positionals,
        flags,
        subcommands,
    })
}

fn find_subcommand_by_tokens<'a>(root: &'a Command, tokens: &[String]) -> Option<&'a Command> {
    let mut current = root;
    for tok in tokens {
        current = current
            .get_subcommands()
            .find(|sub| sub.get_name().eq_ignore_ascii_case(tok))?;
    }
    Some(current)
}

fn map_alias_to_canonical_tokens(tokens: &[String]) -> Vec<String> {
    let Some((first, rest)) = tokens.split_first() else {
        return Vec::new();
    };
    let prefix: &[&str] = match first.as_str() {
        "login" => &["auth", "login"],
        "logout" => &["auth", "logout"],
        "whoami" => &["auth", "whoami"],
        "gate" => &["task", "gate"],
        "checklist" => &["task", "checklist"],
        "assignee" => &["task", "assignee"],
        "label" => &["task", "label"],
        "comment" => &["task", "comment"],
        "link" => &["task", "link"],
        "intake" => &["record", "intake"],
        "file" => &["doc", "file"],
        "weekly" => &["plan", "weekly"],
        "snapshot" => &["plan", "snapshot"],
        "history" => &["plan", "history"],
        "undo" => &["plan", "undo"],
        "my-tasks" => &["workspace", "my-tasks"],
        "home" => &["workspace", "home"],
        "portfolio" => &["workspace", "portfolio"],
        "profile" => &["workspace", "profile"],
        "global" => &["workspace"],
        "team" => &["org", "team"],
        "resource" => &["org", "resource"],
        "stakeholder" => &["org", "stakeholder"],
        "raci" => &["org", "raci"],
        "assignment" => &["org", "assignment"],
        "member" => &["org", "member"],
        "invite" => &["org", "invite"],
        "share" => &["org", "share"],
        "audit" => &["org", "audit"],
        "finance" => &["org", "finance"],
        "init" => &["server", "init"],
        "serve" => &["server", "serve"],
        "service" => &["server", "service"],
        "config" => &["server", "config"],
        "db" => &["server", "db"],
        "gc-blobs" => &["server", "gc-blobs"],
        "admin" => &["server", "admin"],
        _ => return tokens.to_vec(),
    };

    let mut out: Vec<String> = prefix.iter().map(|s| (*s).to_string()).collect();
    out.extend(rest.iter().cloned());
    out
}

fn build_usage_line(
    canonical_path: &str,
    positionals: &[PositionalMeta],
    has_flags: bool,
    has_subcommands: bool,
) -> String {
    let mut usage = canonical_path.to_string();
    if has_flags {
        usage.push_str(" [OPTIONS]");
    }
    for pos in positionals {
        if pos.required {
            let _ = write!(usage, " <{}>", pos.name.to_ascii_uppercase());
        } else {
            let _ = write!(usage, " [{}]", pos.name.to_ascii_uppercase());
        }
    }
    if has_subcommands {
        usage.push_str(" <COMMAND>");
    }
    usage
}

fn is_builtin_help_or_version(arg: &Arg) -> bool {
    matches!(arg.get_id().as_str(), "help" | "version")
}

fn extract_flag_meta(arg: &Arg) -> FlagMeta {
    let takes_value = !matches!(
        arg.get_action(),
        ArgAction::SetTrue
            | ArgAction::SetFalse
            | ArgAction::Count
            | ArgAction::Help
            | ArgAction::Version
    );
    let possible_values = arg
        .get_possible_values()
        .into_iter()
        .filter(|v| !v.is_hide_set())
        .map(|v| v.get_name().to_string())
        .collect();
    let value_name = if takes_value {
        arg.get_value_names()
            .and_then(|names| names.first().map(|s| s.as_str().to_string()))
    } else {
        None
    };

    FlagMeta {
        name: arg.get_id().as_str().to_string(),
        long: arg.get_long().map(|l| format!("--{l}")),
        short: arg.get_short().map(|s| format!("-{s}")),
        env: arg.get_env().and_then(|os| os.to_str()).map(str::to_string),
        required: arg.is_required_set(),
        takes_value,
        value_name,
        possible_values,
        about: arg.get_help().map(ToString::to_string).unwrap_or_default(),
    }
}

fn extract_positional_meta(arg: &Arg) -> PositionalMeta {
    PositionalMeta {
        name: arg.get_id().as_str().to_string(),
        required: arg.is_required_set(),
        about: arg.get_help().map(ToString::to_string).unwrap_or_default(),
    }
}

fn extract_command_meta(cmd: &Command, parent_path: &str) -> CommandMeta {
    let name = cmd.get_name().to_string();
    let full_path = format!("{parent_path} {name}");
    let rel_path = full_path
        .strip_prefix("xplan ")
        .or_else(|| full_path.strip_prefix("xplanner "))
        .unwrap_or(&full_path);

    let mut flags = Vec::new();
    let mut positionals = Vec::new();
    for arg in cmd.get_arguments() {
        if is_builtin_help_or_version(arg) || arg.is_global_set() {
            continue;
        }
        if arg.is_positional() {
            positionals.push(extract_positional_meta(arg));
        } else {
            flags.push(extract_flag_meta(arg));
        }
    }

    let policy = resolve_command_policy(rel_path, cmd);

    let subcommands = cmd
        .get_subcommands()
        .filter(|sub| sub.get_name() != "help")
        .map(|sub| extract_command_meta(sub, &full_path))
        .collect();

    CommandMeta {
        name,
        path: full_path,
        about: cmd.get_about().map(ToString::to_string).unwrap_or_default(),
        hidden: cmd.is_hide_set(),
        flags,
        positionals,
        dry_run_supported: policy.dry_run_supported,
        destructive: policy.destructive,
        required_scope: policy.required_scope,
        s4_sensitive: policy.s4_sensitive,
        subcommands,
    }
}

/// Resolves safety policy metadata from a command's path and flag AST.
fn resolve_command_policy(rel_path: &str, cmd: &Command) -> CommandPolicy {
    let has_dry_run_flag = cmd
        .get_arguments()
        .any(|a| a.get_long() == Some("dry-run") || a.get_id().as_str() == "dry_run");
    let leaf = rel_path.rsplit(' ').next().unwrap_or(rel_path);
    let inferred_destructive = matches!(
        leaf,
        "rm" | "purge"
            | "trash"
            | "revoke"
            | "undo"
            | "delete"
            | "reset-password"
            | "transfer-ownership"
    );

    if let Some(policy) = explicit_command_policy(rel_path, has_dry_run_flag, inferred_destructive)
    {
        return policy;
    }

    inferred_command_policy(rel_path, leaf, has_dry_run_flag, inferred_destructive)
}

fn explicit_command_policy(
    rel_path: &str,
    has_dry_run_flag: bool,
    inferred_destructive: bool,
) -> Option<CommandPolicy> {
    match rel_path {
        "login" | "auth login" | "commands" | "search" | "schema" | "doctor" | "guide"
        | "wbs guide" | "task guide" | "record guide" | "doc guide" | "weekly guide"
        | "plan weekly guide" | "wbs import-path" | "workspace current" | "workspace use"
        | "plan current" | "plan use" | "auth ls" | "auth switch" | "auth status" => {
            Some(CommandPolicy {
                dry_run_supported: false,
                destructive: false,
                required_scope: "none",
                s4_sensitive: false,
            })
        }
        "logout" | "auth logout" | "api" => Some(CommandPolicy {
            dry_run_supported: false,
            destructive: false,
            required_scope: "write",
            s4_sensitive: false,
        }),
        "whoami"
        | "auth whoami"
        | "auth sessions"
        | "auth pats"
        | "mcp"
        | "workspace bootstrap" => Some(CommandPolicy {
            dry_run_supported: false,
            destructive: false,
            required_scope: "read",
            s4_sensitive: false,
        }),
        "auth rm" => Some(CommandPolicy {
            dry_run_supported: false,
            destructive: true,
            required_scope: "none",
            s4_sensitive: false,
        }),
        "auth reauth" => Some(CommandPolicy {
            dry_run_supported: false,
            destructive: false,
            required_scope: "admin",
            s4_sensitive: false,
        }),
        "wbs import"
        | "plan import"
        | "wbs apply"
        | "raci put"
        | "org raci put"
        | "intake accept"
        | "record intake accept" => Some(CommandPolicy {
            dry_run_supported: true,
            destructive: false,
            required_scope: "write",
            s4_sensitive: false,
        }),
        _ if rel_path.starts_with("server")
            || rel_path.starts_with("db")
            || rel_path.starts_with("admin")
            || matches!(
                rel_path,
                "init" | "serve" | "service" | "config" | "gc-blobs"
            ) =>
        {
            Some(CommandPolicy {
                dry_run_supported: has_dry_run_flag,
                destructive: inferred_destructive,
                required_scope: "none",
                s4_sensitive: false,
            })
        }
        _ => None,
    }
}

fn inferred_command_policy(
    rel_path: &str,
    leaf: &str,
    has_dry_run_flag: bool,
    inferred_destructive: bool,
) -> CommandPolicy {
    let s4_sensitive = rel_path.starts_with("finance")
        || rel_path.starts_with("org finance")
        || rel_path.starts_with("resource rates")
        || rel_path.starts_with("org resource rates")
        || rel_path == "portfolio"
        || rel_path == "workspace portfolio"
        || rel_path == "plan brief";

    let required_scope = if rel_path.starts_with("member")
        || rel_path.starts_with("org member")
        || rel_path.starts_with("invite")
        || rel_path.starts_with("org invite")
        || rel_path.starts_with("audit")
        || rel_path.starts_with("org audit")
        || matches!(
            leaf,
            "trash" | "purge" | "break-glass" | "transfer-ownership" | "bulk-pause"
        ) {
        "admin"
    } else if rel_path.starts_with("global")
        || matches!(
            rel_path,
            "workspace docs" | "workspace files" | "workspace activity"
        )
        || matches!(
            leaf,
            "ls" | "get"
                | "current"
                | "core"
                | "brief"
                | "changes"
                | "guide"
                | "import-path"
                | "download"
                | "my-tasks"
                | "home"
                | "portfolio"
                | "profile"
                | "summary"
        )
    {
        "read"
    } else {
        "write"
    };

    CommandPolicy {
        dry_run_supported: has_dry_run_flag,
        destructive: inferred_destructive,
        required_scope,
        s4_sensitive,
    }
}

/// Renders the full command catalog as human-readable text.
pub(crate) fn format_catalog_human(catalog: &CommandCatalog) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "{} v{} (protocol v{})",
        catalog.cli, catalog.version, catalog.protocol_version
    ));
    lines.push(format!("Global flags ({}):", catalog.global_flags.len()));
    for flag in &catalog.global_flags {
        let long = flag.long.as_deref().unwrap_or("");
        let short = flag
            .short
            .as_deref()
            .map(|s| format!("{s}, "))
            .unwrap_or_default();
        lines.push(format!("  {short}{long}  {}", flag.about));
    }
    lines.push(format!("Commands ({}):", catalog.commands.len()));
    for cmd in &catalog.commands {
        lines.push(format!(
            "  {} [scope={}]  {}",
            cmd.name, cmd.required_scope, cmd.about
        ));
    }
    lines.join("\n")
}

/// Renders the compact command catalog as human-readable text.
pub(crate) fn format_compact_catalog_human(catalog: &CompactCommandCatalog) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "{} v{} (compact, {} commands)",
        catalog.cli, catalog.version, catalog.total_commands
    ));
    for group in &catalog.commands {
        lines.push(format!("  {}  {}", group.name, group.about));
        for sub in &group.subcommands {
            lines.push(format!(
                "    {} [scope={}]  {}",
                sub.name, sub.policy.required_scope, sub.about
            ));
        }
    }
    lines.push(catalog.hint.to_string());
    lines.join("\n")
}

fn format_search_human(response: &SearchResponse) -> String {
    if response.matches.is_empty() {
        return format!(
            "No matching commands for '{}' (run `xplan commands` to view all commands)",
            response.query
        );
    }
    let mut lines = vec![format!(
        "Search results for '{}' ({}/{}):",
        response.query,
        response.matches.len(),
        response.total_matched
    )];
    for m in &response.matches {
        lines.push(format!(
            "  {} [scope={}, score={}]  {}",
            m.path, m.required_scope, m.score, m.about
        ));
    }
    lines.push(response.hint.to_string());
    lines.join("\n")
}

fn format_schema_human(schema: &CommandSchema) -> String {
    let mut lines = vec![
        format!("{} (usage: {})", schema.canonical_path, schema.usage),
        format!("  About: {}", schema.about),
        format!(
            "  Policy: scope={}, dryRun={}, destructive={}, s4={}",
            schema.policy.required_scope,
            schema.policy.dry_run_supported,
            schema.policy.destructive,
            schema.policy.s4_sensitive
        ),
    ];
    if !schema.positionals.is_empty() {
        lines.push("  Positionals:".to_string());
        for p in &schema.positionals {
            let req = if p.required { "required" } else { "optional" };
            lines.push(format!("    {} ({req})  {}", p.name, p.about));
        }
    }
    if !schema.flags.is_empty() {
        lines.push("  Flags:".to_string());
        for f in &schema.flags {
            let long = f.long.as_deref().unwrap_or("");
            let short = f
                .short
                .as_deref()
                .map(|s| format!("{s}, "))
                .unwrap_or_default();
            if f.possible_values.is_empty() {
                lines.push(format!("    {short}{long}  {}", f.about));
            } else {
                lines.push(format!(
                    "    {short}{long}  {} [values: {}]",
                    f.about,
                    f.possible_values.join("|")
                ));
            }
        }
    }
    if !schema.subcommands.is_empty() {
        lines.push("  Subcommands:".to_string());
        for sub in &schema.subcommands {
            lines.push(format!("    {}  {}", sub.name, sub.about));
        }
    }
    lines.join("\n")
}
