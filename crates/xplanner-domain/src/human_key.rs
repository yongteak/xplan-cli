//! Human Key 파싱, 결정론적 WBS 아웃라인 번호 산출, Capabilities/DryRun/Brief/Resolve DTO.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::DomainError;

/// 파싱된 Human Key 유형.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedHumanKey {
    /// WBS 계층 아웃라인 번호 (예: `WBS-1.2` -> `[1, 2]`).
    WbsOutline(Vec<usize>),
    /// WBS 사용자 고정 코드 (예: `WBS-BE-01`, `MS-05`, `wbs-ms-05`).
    WbsCustomCode(String),
    /// WBS 원시 태스크 식별자 (예: `UUIDv7` / ULID 등 숫자로 시작할 수 있는 정확 일치 `id`).
    WbsRawId(String),
    /// 실행 작업 일련번호 (예: `TASK-12` -> `12`).
    ExecutionTask(i64),
    /// RAID 기록 (예: `RISK-3` -> `("risk", 3)`).
    Record { kind: &'static str, seq: i64 },
    /// 요구사항 접수 (예: `INTAKE-7` -> `7`).
    Intake(i64),
    /// 문서 (예: `DOC-3` -> `3`).
    Document(i64),
}

impl ParsedHumanKey {
    /// 이 키가 가리키는 도메인 엔티티 유형 문자열을 반환한다.
    pub fn entity_type(&self) -> &'static str {
        match self {
            Self::WbsOutline(_) | Self::WbsCustomCode(_) | Self::WbsRawId(_) => "wbs_task",
            Self::ExecutionTask(_) => "execution_task",
            Self::Record { .. } => "record",
            Self::Intake(_) => "intake",
            Self::Document(_) => "document",
        }
    }
}

fn parse_positive_seq(raw: &str, full_key: &str) -> Result<i64, DomainError> {
    if raw.is_empty() || raw.starts_with('0') || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(DomainError::Validation(format!(
            "유효하지 않은 Human Key 형식입니다: '{full_key}' (0 또는 선행 0 불가, 양의 정수 필요)"
        )));
    }
    let val = raw.parse::<i64>().map_err(|_| {
        DomainError::Validation(format!(
            "Human Key 일련번호가 허용 범위를 초과했습니다: '{full_key}'"
        ))
    })?;
    if val < 1 {
        return Err(DomainError::Validation(format!(
            "유효하지 않은 Human Key 일련번호입니다: '{full_key}'"
        )));
    }
    Ok(val)
}

fn parse_wbs_outline_segments(raw: &str, full_key: &str) -> Result<Vec<usize>, DomainError> {
    if raw.is_empty() || raw.starts_with('.') || raw.ends_with('.') {
        return Err(DomainError::Validation(format!(
            "유효하지 않은 WBS 아웃라인 키입니다: '{full_key}'"
        )));
    }
    let mut segments = Vec::new();
    for part in raw.split('.') {
        if part.is_empty() || part.starts_with('0') || !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(DomainError::Validation(format!(
                "유효하지 않은 WBS 아웃라인 키입니다: '{full_key}' (각 계층 번호는 선행 0 없는 양의 정수여야 합니다)"
            )));
        }
        let n = part.parse::<usize>().map_err(|_| {
            DomainError::Validation(format!(
                "WBS 아웃라인 번호가 범위를 초과했습니다: '{full_key}'"
            ))
        })?;
        if n == 0 {
            return Err(DomainError::Validation(format!(
                "WBS 아웃라인 번호는 1 이상이어야 합니다: '{full_key}'"
            )));
        }
        segments.push(n);
    }
    Ok(segments)
}

/// 사용자 지정 WBS 고정 코드(`custom_code`) 형식을 검증하고 정규화된 문자열을 반환한다.
pub fn validate_custom_code(raw: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(DomainError::Validation(
            "customCode는 1자 이상 64자 이하의 비어 있지 않은 문자열이어야 합니다".to_string(),
        ));
    }
    let bytes = trimmed.as_bytes();
    if !bytes[0].is_ascii_alphabetic() {
        return Err(DomainError::Validation(format!(
            "customCode는 영문자로 시작해야 합니다: '{trimmed}'"
        )));
    }
    if bytes.last().is_some_and(|b| matches!(b, b'-' | b'.')) || trimmed.contains("..") {
        return Err(DomainError::Validation(format!(
            "customCode 형식이 올바르지 않습니다: '{trimmed}'"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(DomainError::Validation(format!(
            "customCode는 영문자, 숫자, 하이픈(-), 밑줄(_), 점(.)만 허용합니다: '{trimmed}'"
        )));
    }
    // 예약된 타 도메인 접두사(TASK-/ISSUE- 등)와 충돌하는 고정 코드는 차단한다.
    if let Some((prefix, _)) = trimmed.split_once('-') {
        let upper = prefix.to_ascii_uppercase();
        if matches!(
            upper.as_str(),
            "TASK" | "ISSUE" | "RISK" | "DEC" | "POL" | "CHG" | "ASM" | "INTAKE" | "DOC"
        ) {
            return Err(DomainError::Validation(format!(
                "customCode에 타 엔티티 예약 접두사({upper}-)를 사용할 수 없습니다: '{trimmed}'"
            )));
        }
        if upper == "WBS" {
            let suffix = &trimmed[4..];
            if !suffix.is_empty()
                && suffix.bytes().all(|b| b.is_ascii_digit() || b == b'.')
                && parse_wbs_outline_segments(suffix, trimmed).is_err()
            {
                return Err(DomainError::Validation(format!(
                    "유효하지 않은 WBS 형식의 customCode입니다: '{trimmed}'"
                )));
            }
        }
    }
    Ok(trimmed.to_string())
}

fn is_valid_wbs_raw_id(trimmed: &str) -> bool {
    if trimmed.is_empty() || trimmed.len() > 64 {
        return false;
    }
    let bytes = trimmed.as_bytes();
    if bytes.first().is_some_and(|b| matches!(b, b'-' | b'.'))
        || bytes.last().is_some_and(|b| matches!(b, b'-' | b'.'))
        || trimmed.contains("..")
    {
        return false;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return false;
    }
    // 숫자/점만으로 구성된 입력은 위에서 이미 거부되지만 방어적으로 영문자 포함을 강제한다.
    if !bytes.iter().any(u8::is_ascii_alphabetic) {
        return false;
    }
    if let Some((prefix, _)) = trimmed.split_once('-') {
        let upper = prefix.to_ascii_uppercase();
        if matches!(
            upper.as_str(),
            "TASK" | "ISSUE" | "RISK" | "DEC" | "POL" | "CHG" | "ASM" | "INTAKE" | "DOC"
        ) {
            return false;
        }
    }
    true
}

/// Human Key 문자열을 엄격하게 파싱한다.
///
/// - `TASK-0`, `TASK-012`, `WBS-0.1`, 숫자만(`12`), 공백 포함 입력은 즉시 `DomainError::Validation`으로 거부한다.
pub fn parse_human_key(raw: &str) -> Result<ParsedHumanKey, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return Err(DomainError::Validation(format!(
            "유효하지 않은 Human Key입니다: '{raw}'"
        )));
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return Err(DomainError::Validation(format!(
            "숫자만으로 이루어진 키는 허용되지 않습니다: '{trimmed}' (예: WBS-1.2, TASK-12)"
        )));
    }

    if let Some((prefix, suffix)) = trimmed.split_once('-') {
        let upper = prefix.to_ascii_uppercase();
        match upper.as_str() {
            "TASK" => {
                let seq = parse_positive_seq(suffix, trimmed)?;
                return Ok(ParsedHumanKey::ExecutionTask(seq));
            }
            "ISSUE" => {
                let seq = parse_positive_seq(suffix, trimmed)?;
                return Ok(ParsedHumanKey::Record { kind: "issue", seq });
            }
            "RISK" => {
                let seq = parse_positive_seq(suffix, trimmed)?;
                return Ok(ParsedHumanKey::Record { kind: "risk", seq });
            }
            "DEC" => {
                let seq = parse_positive_seq(suffix, trimmed)?;
                return Ok(ParsedHumanKey::Record {
                    kind: "decision",
                    seq,
                });
            }
            "POL" => {
                let seq = parse_positive_seq(suffix, trimmed)?;
                return Ok(ParsedHumanKey::Record {
                    kind: "policy",
                    seq,
                });
            }
            "CHG" => {
                let seq = parse_positive_seq(suffix, trimmed)?;
                return Ok(ParsedHumanKey::Record {
                    kind: "change",
                    seq,
                });
            }
            "ASM" => {
                let seq = parse_positive_seq(suffix, trimmed)?;
                return Ok(ParsedHumanKey::Record {
                    kind: "assumption",
                    seq,
                });
            }
            "INTAKE" => {
                let seq = parse_positive_seq(suffix, trimmed)?;
                return Ok(ParsedHumanKey::Intake(seq));
            }
            "DOC" => {
                let seq = parse_positive_seq(suffix, trimmed)?;
                return Ok(ParsedHumanKey::Document(seq));
            }
            "WBS" => {
                if suffix.is_empty() {
                    return Err(DomainError::Validation(format!(
                        "유효하지 않은 WBS 키입니다: '{trimmed}'"
                    )));
                }
                if suffix.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
                    let segments = parse_wbs_outline_segments(suffix, trimmed)?;
                    return Ok(ParsedHumanKey::WbsOutline(segments));
                }
                let code = validate_custom_code(trimmed)?;
                return Ok(ParsedHumanKey::WbsCustomCode(code));
            }
            _ => {}
        }
    }

    match validate_custom_code(trimmed) {
        Ok(code) => Ok(ParsedHumanKey::WbsCustomCode(code)),
        Err(err) => {
            if is_valid_wbs_raw_id(trimmed) {
                Ok(ParsedHumanKey::WbsRawId(trimmed.to_string()))
            } else {
                Err(err)
            }
        }
    }
}

/// 실행 작업 Human Key를 생성한다 (`TASK-12`).
pub fn format_execution_task_key(seq: i64) -> String {
    format!("TASK-{seq}")
}

/// RAID 기록 Human Key를 생성한다 (`ISSUE-4`, `RISK-3`, `DEC-8`, `POL-2`, `CHG-5`, `ASM-1`).
pub fn format_record_key(kind: &str, seq: i64) -> String {
    let prefix = match kind {
        "issue" => "ISSUE",
        "risk" => "RISK",
        "decision" => "DEC",
        "policy" => "POL",
        "change" => "CHG",
        "assumption" => "ASM",
        _ => "REC",
    };
    format!("{prefix}-{seq}")
}

/// 요구사항(Intake) Human Key를 생성한다 (`INTAKE-7`).
pub fn format_intake_key(seq: i64) -> String {
    format!("INTAKE-{seq}")
}

/// 문서 Human Key를 생성한다 (`DOC-3`).
pub fn format_document_key(seq: i64) -> String {
    format!("DOC-{seq}")
}

/// 활성 WBS 작업 `(id, parent_id, rank)` 목록으로부터 결정론적 아웃라인 키(`WBS-1.2`) 맵을 계산한다.
pub fn compute_wbs_outline_keys(
    tasks: &[(String, Option<String>, String)],
) -> HashMap<String, String> {
    let active_ids: HashSet<&str> = tasks.iter().map(|(id, _, _)| id.as_str()).collect();
    let mut children_map: HashMap<Option<&str>, Vec<(&str, &str)>> = HashMap::new();
    for (id, parent_id, rank) in tasks {
        let effective_parent = parent_id
            .as_deref()
            .filter(|pid| active_ids.contains(pid) && *pid != id.as_str());
        children_map
            .entry(effective_parent)
            .or_default()
            .push((id.as_str(), rank.as_str()));
    }
    for siblings in children_map.values_mut() {
        siblings.sort_by(|a, b| a.1.cmp(b.1).then_with(|| a.0.cmp(b.0)));
    }

    let mut out = HashMap::with_capacity(tasks.len());
    let mut visited = HashSet::with_capacity(tasks.len());
    let mut stack: Vec<(&str, String)> = Vec::new();

    if let Some(roots) = children_map.get(&None) {
        for (idx, (id, _)) in roots.iter().enumerate().rev() {
            stack.push((*id, format!("{}", idx + 1)));
        }
    }

    while let Some((id, outline)) = stack.pop() {
        if !visited.insert(id) {
            continue;
        }
        out.insert(id.to_string(), format!("WBS-{outline}"));
        if let Some(children) = children_map.get(&Some(id)) {
            for (idx, (child_id, _)) in children.iter().enumerate().rev() {
                stack.push((*child_id, format!("{outline}.{}", idx + 1)));
            }
        }
    }

    out
}

/// `GET /api/v2/plans/{id}/resolve` 모호성 충돌 시 반환되는 후보 항목.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolveCandidate {
    pub entity_type: String,
    pub entity_id: String,
    pub human_key: String,
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_code: Option<String>,
}

/// `GET /api/v2/plans/{id}/resolve?key=...` 단건 해석 응답.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolveKeyResponse {
    pub plan_id: String,
    pub key: String,
    pub entity_type: String,
    pub entity_id: String,
    pub human_key: String,
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub row_version: Option<i64>,
}

/// `GET /api/v2/meta/capabilities` 액터 메타.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityActorInfo {
    pub user_id: String,
    pub email: String,
    pub auth_kind: String,
    pub client_type: Option<String>,
    pub pat_scopes: Option<Vec<String>>,
}

/// `GET /api/v2/meta/capabilities` 워크스페이스 권한 메타.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityWorkspaceInfo {
    pub id: String,
    pub role: String,
    pub member_type: String,
    pub self_rate_visible: bool,
}

/// `GET /api/v2/meta/capabilities` 플랜 실효 권한 불리언 맵 (`RBAC ∩ patScopes`, INV-CLI-04).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[expect(
    clippy::struct_excessive_bools,
    reason = "maps 1:1 to the 9 explicit capability flags defined in CLI v0.3.0 §4.1"
)]
pub struct PlanCapabilities {
    pub can_read: bool,
    pub can_write_schedule: bool,
    pub can_write_execution_task: bool,
    pub can_confirm_decision_policy: bool,
    pub can_view_s4_financials: bool,
    pub can_write_s4_financials: bool,
    pub can_manage_members: bool,
    pub can_create_share: bool,
    pub can_export: bool,
}

/// `GET /api/v2/meta/capabilities` 플랜 메타.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityPlanInfo {
    pub id: String,
    pub visibility: String,
    pub lifecycle: String,
    pub effective_role: Option<String>,
    pub capabilities: PlanCapabilities,
}

/// `GET /api/v2/meta/capabilities` 서버 기능 플래그.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[expect(
    clippy::struct_excessive_bools,
    reason = "maps 1:1 to server capability feature flags"
)]
pub struct ServerFeaturesInfo {
    pub dry_run_mutations: bool,
    pub human_keys: bool,
    pub plan_brief: bool,
    pub realtime_ws: bool,
}

/// `GET /api/v2/meta/capabilities` 전체 응답.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MetaCapabilitiesResponse {
    pub server_version: String,
    pub api_version: String,
    pub embeds_frontend_dist: bool,
    pub actor: CapabilityActorInfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace: Option<CapabilityWorkspaceInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan: Option<CapabilityPlanInfo>,
    pub features: ServerFeaturesInfo,
}

/// `POST /api/v2/plans/{id}/mutations?dryRun=true` 무커밋 롤백 사전 검증 결과.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MutationDryRunResult {
    pub dry_run: bool,
    pub plan_id: String,
    pub tx_id: String,
    pub current_seq: i64,
    pub expected_next_seq: i64,
    pub deduplicated: bool,
    pub would_create: usize,
    pub would_update: usize,
    pub would_delete: usize,
    pub would_create_deps: usize,
    pub would_update_deps: usize,
    pub would_delete_deps: usize,
    pub pruned_dependency_ids: Vec<String>,
    pub warnings: Vec<String>,
    pub violations: Vec<String>,
}

/// `GET /api/v2/plans/{id}/brief` 임박 마일스톤 항목.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BriefMilestone {
    pub id: String,
    pub human_key: String,
    pub name: String,
    pub deadline: Option<String>,
    pub percent_complete: f64,
}

/// `GET /api/v2/plans/{id}/brief` 플랜 요약 헤더.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BriefPlanInfo {
    pub id: String,
    pub workspace_id: String,
    pub name: String,
    pub lifecycle: String,
    pub visibility: String,
    pub start_date: String,
    pub status_date: String,
    pub current_seq: i64,
    pub overall_progress: f64,
    pub total_wbs_tasks: usize,
    pub overdue_count: usize,
    pub upcoming_milestones: Vec<BriefMilestone>,
}

/// `GET /api/v2/plans/{id}/brief` WBS 1~2레벨 요약 항목.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BriefWbsItem {
    pub id: String,
    pub human_key: String,
    pub name: String,
    pub depth: usize,
    pub duration: i64,
    pub percent_complete: f64,
    pub deadline: Option<String>,
    pub is_overdue: bool,
    pub child_count: usize,
}

/// `GET /api/v2/plans/{id}/brief` 실행 작업 상태별 집계.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BriefExecutionCounts {
    pub total: usize,
    pub not_started: usize,
    pub in_progress: usize,
    pub blocked: usize,
    pub done: usize,
}

/// `GET /api/v2/plans/{id}/brief` 차단된 QA Gate 항목.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BriefBlockedGate {
    pub gate_id: String,
    pub task_id: String,
    pub task_human_key: Option<String>,
    pub task_title: String,
    pub gate_type: String,
    pub title: String,
    pub status: String,
    pub fail_reason: Option<String>,
}

/// `GET /api/v2/plans/{id}/brief` 실행 작업 및 게이트 요약.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BriefExecutionSummary {
    pub counts: BriefExecutionCounts,
    pub blocked_gates: Vec<BriefBlockedGate>,
}

/// `GET /api/v2/plans/{id}/brief` RAID 하이라이트 항목.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BriefRaidItem {
    pub id: String,
    pub human_key: String,
    pub kind: String,
    pub title: String,
    pub status: String,
    pub severity: Option<String>,
    pub due_date: Option<String>,
}

/// `GET /api/v2/plans/{id}/brief` 최근 마감 주간보고 요약.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BriefLatestWeekly {
    pub id: String,
    pub name: String,
    pub period_key: Option<String>,
    pub version: i64,
    pub at_seq: i64,
    pub note: Option<String>,
    pub created_at: String,
    pub payload: Value,
}

/// `GET /api/v2/plans/{id}/brief` [S4 민감] 재무 요약 (`can_view_s4_financials == true` 전용).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BriefFinancialSummary {
    pub currency: String,
    pub total_budget: i64,
    pub actual_cost_total: i64,
    pub solution_cost_total: i64,
    pub task_cost_total: i64,
    pub execution_rate_pct: f64,
}

/// `GET /api/v2/plans/{id}/brief` 토큰 상한 절단 메타.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BriefTruncationInfo {
    pub is_truncated: bool,
    pub max_tokens: usize,
    pub estimated_tokens: usize,
    pub omitted_items: usize,
}

/// `GET /api/v2/plans/{id}/brief` AI 컨텍스트 압축 브리프 전체 응답.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanBriefResponse {
    pub plan: BriefPlanInfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wbs_summary: Option<Vec<BriefWbsItem>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution_summary: Option<BriefExecutionSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raid_highlights: Option<Vec<BriefRaidItem>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_weekly: Option<BriefLatestWeekly>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub financial_summary: Option<BriefFinancialSummary>,
    pub truncated: BriefTruncationInfo,
    pub next_commands: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_human_keys_and_rejects_malformed_inputs() {
        assert_eq!(
            parse_human_key("WBS-1.2.3"),
            Ok(ParsedHumanKey::WbsOutline(vec![1, 2, 3]))
        );
        assert_eq!(
            parse_human_key("WBS-BE-01"),
            Ok(ParsedHumanKey::WbsCustomCode("WBS-BE-01".to_string()))
        );
        assert_eq!(
            parse_human_key("TASK-12"),
            Ok(ParsedHumanKey::ExecutionTask(12))
        );
        assert_eq!(
            parse_human_key("ISSUE-4"),
            Ok(ParsedHumanKey::Record {
                kind: "issue",
                seq: 4
            })
        );
        assert_eq!(
            parse_human_key("RISK-3"),
            Ok(ParsedHumanKey::Record {
                kind: "risk",
                seq: 3
            })
        );
        assert_eq!(
            parse_human_key("DEC-8"),
            Ok(ParsedHumanKey::Record {
                kind: "decision",
                seq: 8
            })
        );
        assert_eq!(
            parse_human_key("POL-2"),
            Ok(ParsedHumanKey::Record {
                kind: "policy",
                seq: 2
            })
        );
        assert_eq!(
            parse_human_key("CHG-5"),
            Ok(ParsedHumanKey::Record {
                kind: "change",
                seq: 5
            })
        );
        assert_eq!(
            parse_human_key("ASM-1"),
            Ok(ParsedHumanKey::Record {
                kind: "assumption",
                seq: 1
            })
        );
        assert_eq!(parse_human_key("INTAKE-7"), Ok(ParsedHumanKey::Intake(7)));
        assert_eq!(parse_human_key("DOC-3"), Ok(ParsedHumanKey::Document(3)));

        for bad in [
            "", "   ", "12", "0", "1.2", "TASK-0", "TASK-012", "TASK-abc", "WBS-0", "WBS-0.1",
            "WBS-1.0", "WBS-01", "WBS-1..2", "WBS-", "RISK-0", "DEC-001", "INTAKE-0", "DOC-01",
            "WBS 1",
        ] {
            assert!(
                parse_human_key(bad).is_err(),
                "malformed key '{bad}' must be rejected"
            );
        }
    }

    #[test]
    fn computes_deterministic_wbs_outline_keys() {
        let tasks = vec![
            ("b".to_string(), None, "a1".to_string()),
            ("a".to_string(), None, "a0".to_string()),
            (
                "a_child_2".to_string(),
                Some("a".to_string()),
                "a1".to_string(),
            ),
            (
                "a_child_1".to_string(),
                Some("a".to_string()),
                "a0".to_string(),
            ),
            (
                "a_grandchild".to_string(),
                Some("a_child_2".to_string()),
                "a0".to_string(),
            ),
        ];
        let map = compute_wbs_outline_keys(&tasks);
        assert_eq!(map.get("a").map(String::as_str), Some("WBS-1"));
        assert_eq!(map.get("a_child_1").map(String::as_str), Some("WBS-1.1"));
        assert_eq!(map.get("a_child_2").map(String::as_str), Some("WBS-1.2"));
        assert_eq!(
            map.get("a_grandchild").map(String::as_str),
            Some("WBS-1.2.1")
        );
        assert_eq!(map.get("b").map(String::as_str), Some("WBS-2"));
    }
}
