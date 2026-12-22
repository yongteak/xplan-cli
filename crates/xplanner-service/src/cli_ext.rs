//! CLI v0.3.0 백엔드 확장 서비스 (`BL-CLI-012`, `BL-CLI-013`):
//! - `GET /api/v2/meta/capabilities` (`RBAC ∩ patScopes`, INV-CLI-04)
//! - `GET /api/v2/plans/{id}/resolve?key=...` (Human Key 리졸버)
//! - `GET /api/v2/plans/{id}/brief` (토큰 상한 AI 압축 브리프, INV-CLI-05 S4 0-바이트 격리, FA-03)

use std::collections::{HashMap, HashSet};

use chrono::Utc;
use serde_json::{json, Value};
use xplanner_domain::{
    compute_wbs_outline_keys, format_record_key, parse_human_key, redact_s4_financial_json,
    BriefBlockedGate, BriefExecutionCounts, BriefExecutionSummary, BriefFinancialSummary,
    BriefLatestWeekly, BriefMilestone, BriefPlanInfo, BriefRaidItem, BriefTruncationInfo,
    BriefWbsItem, CapabilityActorInfo, CapabilityPlanInfo, MetaCapabilitiesResponse,
    PlanBriefResponse, PlanCapabilities, PlanRole, ResolveCandidate, ResolveKeyResponse,
    ServerFeaturesInfo, WbsTaskRecord,
};
use xplanner_storage::StorageError;

use crate::{AppService, AuthenticatedActor, ServiceError};

const DEFAULT_BRIEF_MAX_TOKENS: usize = 4_000;
const MIN_BRIEF_MAX_TOKENS: usize = 200;
const MAX_BRIEF_MAX_TOKENS: usize = 16_000;

pub(crate) fn pat_scopes_allow(pat_scopes: Option<&[String]>, required: &str) -> bool {
    let Some(scopes) = pat_scopes else {
        return true;
    };
    match required {
        "read" => scopes
            .iter()
            .any(|s| matches!(s.as_str(), "read" | "write" | "admin")),
        "write" => scopes
            .iter()
            .any(|s| matches!(s.as_str(), "write" | "admin")),
        "admin" => scopes.iter().any(|s| s == "admin"),
        _ => false,
    }
}

fn estimate_brief_tokens(brief: &PlanBriefResponse) -> usize {
    serde_json::to_string(brief).map_or(0, |s| s.len().div_ceil(4))
}

fn is_unresolved_raid_status(status: &str) -> bool {
    !matches!(
        status,
        "closed" | "resolved" | "mitigated" | "accepted_risk" | "superseded" | "rejected"
    )
}

fn severity_rank(severity: Option<&str>) -> u8 {
    match severity {
        Some("critical") => 0,
        Some("high") => 1,
        Some("medium") => 2,
        Some("low") => 3,
        _ => 4,
    }
}

impl AppService {
    /// `GET /api/v2/meta/capabilities?workspaceId=...&planId=...`
    ///
    /// 액터 인증 정보, 워크스페이스 권한, 플랜 실효 권한(`RBAC ∩ patScopes`, INV-CLI-04) 및 서버 기능을 반환한다.
    pub fn get_meta_capabilities(
        &self,
        actor: &AuthenticatedActor,
        workspace_id: Option<&str>,
        plan_id: Option<&str>,
    ) -> Result<MetaCapabilitiesResponse, ServiceError> {
        let now = Utc::now().to_rfc3339();
        let pat_scopes_slice = actor.pat_scopes.as_deref();
        let pat_read = pat_scopes_allow(pat_scopes_slice, "read");
        let pat_write = pat_scopes_allow(pat_scopes_slice, "write");
        let pat_admin = pat_scopes_allow(pat_scopes_slice, "admin");

        let mut derived_ws_id: Option<String> = None;
        let plan_info = if let Some(pid) = plan_id.map(str::trim).filter(|s| !s.is_empty()) {
            let ctx = self.require_plan_access(pid, &actor.user.id)?;
            derived_ws_id = Some(ctx.workspace_id.clone());
            let visibility = self
                .storage
                .get_plan_visibility(pid)?
                .unwrap_or_else(|| "workspace".to_string());
            let effective_role = ctx.effective_role(&now);
            let can_export = ctx.can_read(&now)
                && (ctx.cap_export || effective_role.is_some_and(|r| r >= PlanRole::Admin))
                && pat_read;

            Some(CapabilityPlanInfo {
                id: ctx.plan_id.clone(),
                visibility,
                lifecycle: ctx.lifecycle.as_str().to_string(),
                effective_role: effective_role.map(|r| r.as_str().to_string()),
                capabilities: PlanCapabilities {
                    can_read: ctx.can_read(&now) && pat_read,
                    can_write_schedule: ctx.can_write_schedule(&now) && pat_write,
                    can_write_execution_task: ctx.can_create_execution_task(&now) && pat_write,
                    can_confirm_decision_policy: ctx
                        .can_create_record("decision", "accepted", &now)
                        && pat_write,
                    can_view_s4_financials: ctx.can_view_s4_financials(&now) && pat_read,
                    can_write_s4_financials: ctx.can_write_s4_financials(&now) && pat_write,
                    can_manage_members: ctx.can_manage_members(&now) && pat_admin,
                    can_create_share: ctx.can_create_share(&now) && pat_write,
                    can_export,
                },
            })
        } else {
            None
        };

        let explicit_ws = workspace_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let target_ws = explicit_ws.clone().or(derived_ws_id);
        let workspace_info = if let Some(ws_id) = target_ws {
            let found = self
                .storage
                .get_workspace_capability_info(&ws_id, &actor.user.id)?;
            if found.is_none() && explicit_ws.is_some() {
                return Err(ServiceError::Storage(StorageError::NotFound(format!(
                    "workspace={ws_id}"
                ))));
            }
            found
        } else {
            None
        };

        Ok(MetaCapabilitiesResponse {
            server_version: env!("CARGO_PKG_VERSION").to_string(),
            api_version: "v2".to_string(),
            embeds_frontend_dist: false,
            actor: CapabilityActorInfo {
                user_id: actor.user.id.clone(),
                email: actor.user.email.clone(),
                auth_kind: if actor.pat_id.is_some() {
                    "pat".to_string()
                } else {
                    "jwt".to_string()
                },
                client_type: actor.client_type.clone(),
                pat_scopes: actor.pat_scopes.clone(),
            },
            workspace: workspace_info,
            plan: plan_info,
            features: ServerFeaturesInfo {
                dry_run_mutations: true,
                human_keys: true,
                plan_brief: true,
                realtime_ws: true,
            },
        })
    }

    /// `GET /api/v2/plans/{id}/resolve?key=...` Human Key 단건 해석.
    ///
    /// - 형식 오류(`TASK-0`, `TASK-012`, `WBS-0.1`, 숫자만): `400 validation_failed`
    /// - 타인 `private` 문서 및 미존재 키: `404 not_found`
    /// - 2건 이상 모호한 매칭: `409 ambiguous_key` + `candidates[]`
    pub fn resolve_plan_key(
        &self,
        plan_id: &str,
        user_id: &str,
        raw_key: &str,
        expected_entity_type: Option<&str>,
    ) -> Result<ResolveKeyResponse, ServiceError> {
        let _ctx = self.require_plan_access(plan_id, user_id)?;
        let parsed = parse_human_key(raw_key).map_err(|e| ServiceError::ValidationCode {
            code: "validation_failed",
            message: e.to_string(),
        })?;

        if let Some(expected) = expected_entity_type
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if parsed.entity_type() != expected {
                return Err(ServiceError::ValidationCode {
                    code: "validation_failed",
                    message: format!(
                        "요청한 엔티티 유형({expected})과 키 '{raw_key}'의 유형({})이 일치하지 않습니다",
                        parsed.entity_type()
                    ),
                });
            }
        }

        let mut matches =
            self.storage
                .resolve_human_key(plan_id, &parsed, raw_key.trim(), user_id)?;
        match matches.len() {
            0 => Err(ServiceError::Storage(StorageError::NotFound(format!(
                "key={}",
                raw_key.trim()
            )))),
            1 => Ok(matches.remove(0)),
            _ => {
                let candidates: Vec<ResolveCandidate> = matches
                    .into_iter()
                    .map(|m| ResolveCandidate {
                        entity_type: m.entity_type,
                        entity_id: m.entity_id,
                        human_key: m.human_key,
                        title: m.title,
                        custom_code: m.custom_code,
                    })
                    .collect();
                Err(ServiceError::ConflictWithDetails {
                    code: "ambiguous_key",
                    message: format!(
                        "키 '{}'에 일치하는 항목이 {}건입니다. ULID 또는 고유 코드를 지정해 주세요",
                        raw_key.trim(),
                        candidates.len()
                    ),
                    details: json!({ "candidates": candidates }),
                })
            }
        }
    }

    /// `GET /api/v2/plans/{id}/brief?maxTokens=4000&include=wbs,tasks,risks,gates,weekly`
    ///
    /// 토큰 상한 내 AI 컨텍스트 압축 브리프를 생성한다.
    /// - INV-CLI-05: `!can_view_s4_financials`이면 `financialSummary` 키 자체를 생략하고 주간보고 페이로드의 S4 키도 완전 제거한다.
    /// - FA-03: 순수 읽기 전용이며 `plans.current_seq`를 절대 변경하지 않는다.
    #[expect(
        clippy::too_many_lines,
        reason = "assembles and token-trims all 6 brief sections with strict S4 isolation"
    )]
    pub fn get_plan_brief(
        &self,
        plan_id: &str,
        user_id: &str,
        max_tokens: Option<usize>,
        include: Option<&str>,
    ) -> Result<PlanBriefResponse, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        let can_view_s4 = ctx.can_view_s4_financials(&now);
        let budget_tokens = max_tokens
            .unwrap_or(DEFAULT_BRIEF_MAX_TOKENS)
            .clamp(MIN_BRIEF_MAX_TOKENS, MAX_BRIEF_MAX_TOKENS);

        let include_set: HashSet<String> = match include.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let mut set = HashSet::new();
                for token in raw.split(',') {
                    let norm = token.trim().to_ascii_lowercase();
                    if norm.is_empty() {
                        continue;
                    }
                    if !matches!(
                        norm.as_str(),
                        "wbs" | "tasks" | "risks" | "gates" | "weekly" | "finance"
                    ) {
                        return Err(ServiceError::Validation(format!(
                            "지원되지 않는 brief include 항목입니다: {norm}"
                        )));
                    }
                    set.insert(norm);
                }
                set
            }
            None => ["wbs", "tasks", "risks", "gates", "weekly"]
                .into_iter()
                .map(str::to_string)
                .collect(),
        };

        let core = self
            .storage
            .get_plan_core(plan_id, user_id, ctx)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!("plan={plan_id}")))
            })?;
        let status_date = core.plan.status_date.clone();

        // WBS 통계, 아웃라인 트리(1~2레벨), 임박 마일스톤 산출
        let wbs_tasks = &core.tasks;
        let total_wbs_tasks = wbs_tasks.len();
        let overall_progress = if total_wbs_tasks == 0 {
            0.0
        } else {
            let sum: f64 = wbs_tasks.iter().map(|t| t.percent_complete).sum();
            #[expect(
                clippy::cast_precision_loss,
                reason = "task count precision fits safely in f64 for progress percentage"
            )]
            let avg = sum / (total_wbs_tasks as f64);
            (avg * 100.0).round() / 100.0
        };

        let mut overdue_count = wbs_tasks
            .iter()
            .filter(|t| {
                t.percent_complete < 100.0
                    && t.deadline
                        .as_deref()
                        .is_some_and(|dl| dl < status_date.as_str())
            })
            .count();

        let outline_tuples: Vec<(String, Option<String>, String)> = wbs_tasks
            .iter()
            .map(|t| (t.id.clone(), t.parent_id.clone(), t.rank.clone()))
            .collect();
        let outline_map = compute_wbs_outline_keys(&outline_tuples);

        let mut upcoming_milestones: Vec<BriefMilestone> = wbs_tasks
            .iter()
            .filter(|t| {
                (t.duration == 0 || t.progress_method == "milestone") && t.percent_complete < 100.0
            })
            .map(|t| BriefMilestone {
                id: t.id.clone(),
                human_key: t
                    .human_key
                    .clone()
                    .or_else(|| outline_map.get(&t.id).cloned())
                    .unwrap_or_else(|| t.id.clone()),
                name: t.name.clone(),
                deadline: t.deadline.clone().or_else(|| t.constraint_date.clone()),
                percent_complete: t.percent_complete,
            })
            .collect();
        upcoming_milestones.sort_by(|a, b| {
            let da = a.deadline.as_deref().unwrap_or("9999-12-31");
            let db = b.deadline.as_deref().unwrap_or("9999-12-31");
            da.cmp(db).then_with(|| a.human_key.cmp(&b.human_key))
        });
        upcoming_milestones.truncate(5);

        let wbs_summary = if include_set.contains("wbs") {
            Some(build_wbs_summary_levels(
                wbs_tasks,
                &outline_map,
                &status_date,
            ))
        } else {
            None
        };

        // 실행 작업 및 QA Gate 요약
        let exec_tasks = self.storage.list_execution_tasks(plan_id)?;
        overdue_count += exec_tasks
            .iter()
            .filter(|t| {
                t.status != "done"
                    && t.due_date
                        .as_deref()
                        .is_some_and(|dd| dd < status_date.as_str())
            })
            .count();

        let execution_summary = if include_set.contains("tasks") || include_set.contains("gates") {
            let mut counts = BriefExecutionCounts {
                total: exec_tasks.len(),
                ..BriefExecutionCounts::default()
            };
            let mut blocked_gates = Vec::new();
            for task in &exec_tasks {
                match task.status.as_str() {
                    "notStarted" => counts.not_started += 1,
                    "inProgress" => counts.in_progress += 1,
                    "blocked" => counts.blocked += 1,
                    "done" => counts.done += 1,
                    _ => {}
                }
                if include_set.contains("gates") {
                    for gate in &task.gates {
                        if gate.status == "failed"
                            || (task.status == "blocked" && gate.status != "passed")
                        {
                            blocked_gates.push(BriefBlockedGate {
                                gate_id: gate.id.clone(),
                                task_id: task.id.clone(),
                                task_human_key: task.human_key.clone(),
                                task_title: task.title.clone(),
                                gate_type: gate.gate_type.clone(),
                                title: gate.title.clone(),
                                status: gate.status.clone(),
                                fail_reason: gate.fail_reason.clone(),
                            });
                        }
                    }
                }
            }
            Some(BriefExecutionSummary {
                counts,
                blocked_gates,
            })
        } else {
            None
        };

        // RAID 하이라이트 (미해결 고심각도 issue/risk + 최근 decision/policy)
        let raid_highlights = if include_set.contains("risks") {
            let records = self.storage.list_records(plan_id)?;
            let mut issues_risks: Vec<BriefRaidItem> = records
                .iter()
                .filter(|r| {
                    matches!(r.kind.as_str(), "issue" | "risk")
                        && is_unresolved_raid_status(&r.status)
                })
                .map(|r| BriefRaidItem {
                    id: r.id.clone(),
                    human_key: r
                        .human_key
                        .clone()
                        .unwrap_or_else(|| format_record_key(&r.kind, r.seq)),
                    kind: r.kind.clone(),
                    title: r.title.clone(),
                    status: r.status.clone(),
                    severity: r.severity.clone(),
                    due_date: r.due_date.clone(),
                })
                .collect();
            issues_risks.sort_by(|a, b| {
                severity_rank(a.severity.as_deref())
                    .cmp(&severity_rank(b.severity.as_deref()))
                    .then_with(|| a.human_key.cmp(&b.human_key))
            });

            let mut decisions_policies: Vec<BriefRaidItem> = records
                .iter()
                .filter(|r| matches!(r.kind.as_str(), "decision" | "policy"))
                .map(|r| BriefRaidItem {
                    id: r.id.clone(),
                    human_key: r
                        .human_key
                        .clone()
                        .unwrap_or_else(|| format_record_key(&r.kind, r.seq)),
                    kind: r.kind.clone(),
                    title: r.title.clone(),
                    status: r.status.clone(),
                    severity: r.severity.clone(),
                    due_date: r.due_date.clone(),
                })
                .collect();
            decisions_policies.reverse();
            decisions_policies.truncate(5);

            issues_risks.extend(decisions_policies);
            Some(issues_risks)
        } else {
            None
        };

        // 최근 마감 주간보고 1건 (S4 비권한자는 payload 내 S4 재무 키 완전 제거)
        let latest_weekly = if include_set.contains("weekly") {
            let mut closed = self
                .storage
                .list_plan_snapshots(plan_id, Some("weekly_closed"))?;
            closed.sort_by(|a, b| {
                b.created_at
                    .cmp(&a.created_at)
                    .then_with(|| b.version.cmp(&a.version))
            });
            closed.into_iter().next().map(|mut snap| {
                if !can_view_s4 {
                    redact_s4_financial_json(&mut snap.payload);
                }
                BriefLatestWeekly {
                    id: snap.id,
                    name: snap.name,
                    period_key: snap.period_key,
                    version: snap.version,
                    at_seq: snap.at_seq,
                    note: snap.note,
                    created_at: snap.created_at,
                    payload: snap.payload,
                }
            })
        } else {
            None
        };

        // INV-CLI-05: !can_view_s4이면 finance_* 테이블을 조회조차 하지 않으며 financialSummary 키 자체를 생략한다.
        let financial_summary = if can_view_s4 {
            let fin = self.storage.get_plan_financials(plan_id)?;
            let total_budget = fin.budget.as_ref().map_or(0, |b| b.total_budget);
            let currency = fin
                .budget
                .as_ref()
                .map_or_else(|| "KRW".to_string(), |b| b.currency.clone());
            let actual_cost_total: i64 = fin.cost_actuals.iter().map(|c| c.amount).sum();
            let solution_cost_total: i64 = fin.solutions.iter().map(|s| s.total_cost).sum();
            let task_cost_total: i64 = fin.task_costs.iter().map(|t| t.actual_cost).sum();
            let spent = actual_cost_total
                .saturating_add(solution_cost_total)
                .saturating_add(task_cost_total);
            let execution_rate_pct = if total_budget > 0 {
                #[expect(
                    clippy::cast_precision_loss,
                    reason = "budget totals fit well within f64 mantissa for percentage display"
                )]
                let rate = (spent as f64) / (total_budget as f64) * 100.0;
                (rate * 100.0).round() / 100.0
            } else {
                0.0
            };
            Some(BriefFinancialSummary {
                currency,
                total_budget,
                actual_cost_total,
                solution_cost_total,
                task_cost_total,
                execution_rate_pct,
            })
        } else {
            None
        };

        let mut next_commands = vec![
            format!("xplan wbs ls --plan {plan_id} -q"),
            format!("xplan task ls --plan {plan_id} -q"),
            format!("xplan record ls --plan {plan_id} -q"),
            format!("xplan plan weekly closed ls --plan {plan_id} -q"),
        ];
        if can_view_s4 {
            next_commands.push(format!("xplan org finance summary --plan {plan_id} -q"));
        }

        let mut brief = PlanBriefResponse {
            plan: BriefPlanInfo {
                id: core.plan.id,
                workspace_id: core.plan.workspace_id,
                name: core.plan.name,
                lifecycle: core.plan.lifecycle,
                visibility: core.plan.visibility,
                start_date: core.plan.start_date,
                status_date,
                current_seq: core.current_seq,
                overall_progress,
                total_wbs_tasks,
                overdue_count,
                upcoming_milestones,
            },
            wbs_summary,
            execution_summary,
            raid_highlights,
            latest_weekly,
            financial_summary,
            truncated: BriefTruncationInfo {
                is_truncated: false,
                max_tokens: budget_tokens,
                estimated_tokens: 0,
                omitted_items: 0,
            },
            next_commands,
        };

        enforce_brief_token_budget(&mut brief, budget_tokens);
        Ok(brief)
    }
}

fn build_wbs_summary_levels(
    tasks: &[WbsTaskRecord],
    outline_map: &HashMap<String, String>,
    status_date: &str,
) -> Vec<BriefWbsItem> {
    let active_ids: HashSet<&str> = tasks.iter().map(|t| t.id.as_str()).collect();
    let mut children_by_parent: HashMap<Option<&str>, Vec<&WbsTaskRecord>> = HashMap::new();
    for task in tasks {
        let effective_parent = task
            .parent_id
            .as_deref()
            .filter(|pid| active_ids.contains(pid) && *pid != task.id.as_str());
        children_by_parent
            .entry(effective_parent)
            .or_default()
            .push(task);
    }
    for siblings in children_by_parent.values_mut() {
        siblings.sort_by(|a, b| a.rank.cmp(&b.rank).then_with(|| a.id.cmp(&b.id)));
    }

    let mut out = Vec::new();
    if let Some(roots) = children_by_parent.get(&None) {
        for root in roots {
            let root_children = children_by_parent
                .get(&Some(root.id.as_str()))
                .map_or(0, Vec::len);
            out.push(wbs_record_to_brief_item(
                root,
                0,
                root_children,
                outline_map,
                status_date,
            ));
            if let Some(level1) = children_by_parent.get(&Some(root.id.as_str())) {
                for child in level1 {
                    let grand_count = children_by_parent
                        .get(&Some(child.id.as_str()))
                        .map_or(0, Vec::len);
                    out.push(wbs_record_to_brief_item(
                        child,
                        1,
                        grand_count,
                        outline_map,
                        status_date,
                    ));
                }
            }
        }
    }
    out
}

fn wbs_record_to_brief_item(
    task: &WbsTaskRecord,
    depth: usize,
    child_count: usize,
    outline_map: &HashMap<String, String>,
    status_date: &str,
) -> BriefWbsItem {
    let is_overdue = task.percent_complete < 100.0
        && task.deadline.as_deref().is_some_and(|dl| dl < status_date);
    BriefWbsItem {
        id: task.id.clone(),
        human_key: task
            .human_key
            .clone()
            .or_else(|| outline_map.get(&task.id).cloned())
            .unwrap_or_else(|| task.id.clone()),
        name: task.name.clone(),
        depth,
        duration: task.duration,
        percent_complete: task.percent_complete,
        deadline: task.deadline.clone(),
        is_overdue,
        child_count,
    }
}

fn enforce_brief_token_budget(brief: &mut PlanBriefResponse, max_tokens: usize) {
    let mut omitted = 0usize;

    // 1. 주간보고 페이로드가 크면 압축 객체로 축소
    if estimate_brief_tokens(brief) > max_tokens {
        if let Some(ref mut weekly) = brief.latest_weekly {
            if weekly.payload != Value::Null && weekly.payload != json!({}) {
                weekly.payload = json!({ "truncated": true });
                omitted += 1;
            }
        }
    }

    // 2. RAID 하이라이트 뒤에서부터 축소
    while estimate_brief_tokens(brief) > max_tokens {
        let Some(ref mut raids) = brief.raid_highlights else {
            break;
        };
        if raids.pop().is_some() {
            omitted += 1;
        } else {
            break;
        }
    }

    // 3. 차단된 QA Gate 목록 축소
    while estimate_brief_tokens(brief) > max_tokens {
        let Some(ref mut exec) = brief.execution_summary else {
            break;
        };
        if exec.blocked_gates.pop().is_some() {
            omitted += 1;
        } else {
            break;
        }
    }

    // 4. WBS 요약 항목 축소
    while estimate_brief_tokens(brief) > max_tokens {
        let Some(ref mut wbs) = brief.wbs_summary else {
            break;
        };
        if wbs.pop().is_some() {
            omitted += 1;
        } else {
            break;
        }
    }

    // 5. 임박 마일스톤 축소
    while estimate_brief_tokens(brief) > max_tokens {
        if brief.plan.upcoming_milestones.pop().is_some() {
            omitted += 1;
        } else {
            break;
        }
    }

    // 6. 매우 작은 maxTokens(예: 200)에서는 주간보고 섹션 자체 생략
    if estimate_brief_tokens(brief) > max_tokens && brief.latest_weekly.is_some() {
        brief.latest_weekly = None;
        omitted += 1;
    }

    brief.truncated = BriefTruncationInfo {
        is_truncated: omitted > 0,
        max_tokens,
        estimated_tokens: 0,
        omitted_items: omitted,
    };
    brief.truncated.estimated_tokens = estimate_brief_tokens(brief);
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::thread;

    use serde_json::json;
    use xplanner_domain::{
        CloseWeeklyInput, ConflictPolicy, CreateCostActualInput, CreateDocumentInput,
        CreateExecutionTaskInput, CreateGateTagInput, CreateIntakeInput, CreatePatInput,
        CreateRecordInput, CreateSolutionInput, DeviceApproveInput, DeviceInitInput,
        DevicePollInput, DomainCommand, DomainError, MutationBatch, PatchGateTagInput,
        PutWeeklyDraftInput, UpsertFinanceBudgetInput, UpsertPlanMemberInput,
    };
    use xplanner_storage::StorageError;

    use crate::{
        AppConfig, AppService, CreatePlanInput, LoginInput, ServiceError, SetupOwnerInput,
        SignupInput,
    };

    type TestEnv = (tempfile::TempDir, AppService, String, String, String);

    fn setup_service_with_owner() -> Result<TestEnv, Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let mut cfg = AppConfig::default();
        cfg.database.sqlite.path = dir.path().join("xplanner.db");
        cfg.storage.local.root_dir = dir.path().join("uploads");
        cfg.auth.jwt_secret_file = dir.path().join("jwt.key");
        cfg.auth.allow_self_signup = true;
        let svc = AppService::from_config(cfg)?;
        svc.storage().migrate()?;

        let owner = svc.setup_initial_owner(SetupOwnerInput {
            email: "owner@corp.kr".to_string(),
            password: "strong-password-123".to_string(),
            display_name: "대표".to_string(),
            workspace_name: Some("본사".to_string()),
            device_label: Some("web-browser".to_string()),
            ip_address: None,
        })?;
        let ws_id = owner.default_workspace_id.ok_or("default ws missing")?;
        let plan = svc.create_plan(
            &owner.user.id,
            &CreatePlanInput {
                workspace_id: ws_id.clone(),
                name: "CLI v0.3.0 프로젝트".to_string(),
                visibility: Some("workspace".to_string()),
                start_date: "2026-01-05".to_string(),
                status_date: "2026-06-15".to_string(),
            },
        )?;
        Ok((dir, svc, owner.user.id, ws_id, plan.id))
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        clippy::too_many_lines,
        reason = "CEGIS FA-01 proof verifies CLI vs Desktop vs PAT vs Web session isolation"
    )]
    fn cegis_fa01_device_auth_client_type_isolation_and_pat_filtering(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (_dir, svc, owner_id, _ws_id, _plan_id) = setup_service_with_owner()?;

        // 웹 세션 발급
        let web_login = svc.login(LoginInput {
            email: "owner@corp.kr".to_string(),
            password: "strong-password-123".to_string(),
            device_label: Some("Chrome".to_string()),
            ip_address: None,
        })?;

        // 1. CLI 기기 인증 흐름
        let cli_init = svc.device_auth_init(&DeviceInitInput {
            device_name: Some("MacBook-Pro (darwin-arm64)".to_string()),
            client_type: Some("cli".to_string()),
            requested_scopes: Some(vec!["read".to_string(), "write".to_string()]),
        })?;
        assert_eq!(cli_init.client_type, "cli");
        assert!(cli_init.verify_path.contains("client=cli"));
        assert_eq!(cli_init.requested_scopes, vec!["read", "write"]);

        let cli_approve = svc.device_auth_approve(
            &svc.signed_in(&owner_id)?,
            &DeviceApproveInput {
                numeric_code: cli_init.numeric_code,
                connect_token: Some(cli_init.connect_token.clone()),
            },
            None,
        )?;
        assert_eq!(cli_approve.client_type, "cli");
        assert_eq!(cli_approve.scopes, vec!["read", "write"]);
        assert_eq!(cli_approve.requested_scopes, vec!["read", "write"]);

        let cli_poll = svc.device_auth_poll(&DevicePollInput {
            connect_token: cli_init.connect_token.clone(),
        })?;
        let cli_pat = cli_poll.pat_token.ok_or("cli pat missing")?;
        let cli_pat_id = cli_poll.pat_id.ok_or("cli pat_id missing")?;
        assert_eq!(cli_poll.client_type.as_deref(), Some("cli"));
        assert_eq!(
            cli_poll.device_name.as_deref(),
            Some("MacBook-Pro (darwin-arm64)")
        );
        // 2회차 폴링은 원문 PAT 재반환 금지
        assert!(svc
            .device_auth_poll(&DevicePollInput {
                connect_token: cli_init.connect_token,
            })?
            .pat_token
            .is_none());

        // 2. Desktop 기기 인증 흐름 (clientType, requestedScopes 생략 시 하위호환 기본값 desktop / [read, write])
        let desk_init = svc.device_auth_init(&DeviceInitInput {
            device_name: Some("Office iMac".to_string()),
            client_type: None,
            requested_scopes: None,
        })?;
        assert_eq!(desk_init.client_type, "desktop");
        assert!(desk_init.verify_path.contains("client=desktop"));
        assert_eq!(desk_init.requested_scopes, vec!["read", "write"]);

        svc.device_auth_approve(
            &svc.signed_in(&owner_id)?,
            &DeviceApproveInput {
                numeric_code: desk_init.numeric_code,
                connect_token: Some(desk_init.connect_token.clone()),
            },
            None,
        )?;
        let desk_poll = svc.device_auth_poll(&DevicePollInput {
            connect_token: desk_init.connect_token,
        })?;
        let desk_pat = desk_poll.pat_token.ok_or("desktop pat missing")?;
        assert_eq!(desk_poll.client_type.as_deref(), Some("desktop"));

        // 3. 수동 PAT 발급
        let manual_pat = svc.create_pat(
            &svc.signed_in(&owner_id)?,
            &CreatePatInput {
                name: "CI Bot".to_string(),
                scopes: Some(vec!["read".to_string()]),
                expires_in_days: Some(30),
            },
            None,
        )?;
        assert_eq!(manual_pat.pat.client_type, "pat");
        assert_eq!(manual_pat.pat.device_name, None);

        // 4. clientType 필터 조회 검증
        let cli_list = svc.list_pats(&owner_id, Some("cli"))?;
        assert_eq!(cli_list.len(), 1);
        assert_eq!(cli_list[0].client_type, "cli");
        assert_eq!(
            cli_list[0].device_name.as_deref(),
            Some("MacBook-Pro (darwin-arm64)")
        );

        let desk_list = svc.list_pats(&owner_id, Some("desktop"))?;
        assert_eq!(desk_list.len(), 1);
        assert_eq!(desk_list[0].client_type, "desktop");

        let pat_list = svc.list_pats(&owner_id, Some("pat"))?;
        assert_eq!(pat_list.len(), 1);
        assert_eq!(pat_list[0].client_type, "pat");

        assert_eq!(svc.list_pats(&owner_id, None)?.len(), 3);

        // 5. FA-01: CLI PAT만 폐기 시 Desktop PAT, 수동 PAT, 웹 세션 모두 무영향
        assert!(svc.revoke_pat(&owner_id, &cli_pat_id, None)?);
        assert!(matches!(
            svc.authenticate_bearer(&cli_pat),
            Err(ServiceError::Unauthorized(_))
        ));
        assert_eq!(svc.authenticate_bearer(&desk_pat)?.user.id, owner_id);
        assert_eq!(
            svc.authenticate_bearer(&manual_pat.token)?.user.id,
            owner_id
        );
        let refreshed = svc.refresh_session(&web_login.tokens.refresh_token, None, None)?;
        assert_eq!(refreshed.user.id, owner_id);

        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "verifies admin scope propagation onto verifyPath/verifyUrl and DeviceApproveResult.requestedScopes"
    )]
    fn cegis_bl_cli_010_admin_scope_propagates_to_verify_path_and_approve_result(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (_dir, svc, owner_id, _ws_id, _plan_id) = setup_service_with_owner()?;

        let admin_init = svc.device_auth_init(&DeviceInitInput {
            device_name: Some("Admin Terminal".to_string()),
            client_type: Some("cli".to_string()),
            requested_scopes: Some(vec![
                "read".to_string(),
                "write".to_string(),
                "admin".to_string(),
            ]),
        })?;
        assert_eq!(admin_init.client_type, "cli");
        assert!(admin_init.verify_path.contains("client=cli"));
        assert!(admin_init.verify_path.contains("scope=read,write,admin"));
        assert_eq!(admin_init.verify_url, admin_init.verify_path);

        let approved = svc.device_auth_approve(
            &svc.signed_in(&owner_id)?,
            &DeviceApproveInput {
                numeric_code: admin_init.numeric_code,
                connect_token: Some(admin_init.connect_token),
            },
            None,
        )?;
        assert_eq!(approved.client_type, "cli");
        assert_eq!(approved.scopes, vec!["read", "write", "admin"]);
        assert_eq!(approved.requested_scopes, vec!["read", "write", "admin"]);

        // 비-admin CLI 요청에는 불필요한 scope 쿼리가 붙지 않음
        let standard_init = svc.device_auth_init(&DeviceInitInput {
            device_name: Some("Standard CLI".to_string()),
            client_type: Some("cli".to_string()),
            requested_scopes: Some(vec!["read".to_string(), "write".to_string()]),
        })?;
        assert!(standard_init.verify_path.contains("client=cli"));
        assert!(!standard_init.verify_path.contains("scope="));

        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "CEGIS INV-CLI-04 proof verifies RBAC intersection with PAT scopes"
    )]
    fn cegis_inv_cli_04_meta_capabilities_intersection() -> Result<(), Box<dyn std::error::Error>> {
        let (_dir, svc, owner_id, ws_id, plan_id) = setup_service_with_owner()?;

        // Owner + read-only PAT -> effectiveRole=owner이지만 모든 쓰기/관리 권한은 false
        let ro_pat = svc.create_pat(
            &svc.signed_in(&owner_id)?,
            &CreatePatInput {
                name: "readonly".to_string(),
                scopes: Some(vec!["read".to_string()]),
                expires_in_days: Some(7),
            },
            None,
        )?;
        let ro_actor = svc.authenticate_bearer(&ro_pat.token)?;
        let ro_caps = svc.get_meta_capabilities(&ro_actor, Some(&ws_id), Some(&plan_id))?;
        assert!(!ro_caps.embeds_frontend_dist);
        assert_eq!(ro_caps.actor.auth_kind, "pat");
        assert_eq!(ro_caps.actor.client_type.as_deref(), Some("pat"));
        let ro_plan = ro_caps.plan.ok_or("plan capabilities missing")?;
        assert_eq!(ro_plan.effective_role.as_deref(), Some("owner"));
        assert!(ro_plan.capabilities.can_read);
        assert!(ro_plan.capabilities.can_view_s4_financials);
        assert!(ro_plan.capabilities.can_export);
        assert!(!ro_plan.capabilities.can_write_schedule);
        assert!(!ro_plan.capabilities.can_write_execution_task);
        assert!(!ro_plan.capabilities.can_confirm_decision_policy);
        assert!(!ro_plan.capabilities.can_write_s4_financials);
        assert!(!ro_plan.capabilities.can_manage_members);
        assert!(!ro_plan.capabilities.can_create_share);

        // Owner + read+write PAT -> 쓰기는 true, admin 전용 manageMembers는 false
        let write_pat = svc.create_pat(
            &svc.signed_in(&owner_id)?,
            &CreatePatInput {
                name: "rw".to_string(),
                scopes: Some(vec!["read".to_string(), "write".to_string()]),
                expires_in_days: Some(7),
            },
            None,
        )?;
        let write_actor = svc.authenticate_bearer(&write_pat.token)?;
        let write_caps = svc.get_meta_capabilities(&write_actor, Some(&ws_id), Some(&plan_id))?;
        let write_plan = write_caps.plan.ok_or("plan capabilities missing")?;
        assert!(write_plan.capabilities.can_write_schedule);
        assert!(write_plan.capabilities.can_write_s4_financials);
        assert!(!write_plan.capabilities.can_manage_members);

        // FA-03: capabilities 호출은 current_seq 불변
        let core = svc.get_plan_core(&plan_id, &owner_id)?;
        assert_eq!(core.current_seq, 0);

        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        clippy::too_many_lines,
        reason = "CEGIS INV-CLI-03, FA-03, ASM-06 proof verifies dryRun rollback purity and concurrency"
    )]
    fn cegis_inv_cli_03_and_asm06_dry_run_purity_and_concurrency(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (_dir, svc, owner_id, _ws_id, plan_id) = setup_service_with_owner()?;

        // 초기 작업 2개 커밋 (seq = 2)
        let init_res = svc.apply_plan_mutations(
            &plan_id,
            &owner_id,
            &MutationBatch {
                client_op_id: Some("init-dry-test".to_string()),
                tx_id: "tx-init".to_string(),
                base_seq: 0,
                commands: vec![
                    DomainCommand::WbsTaskCreate {
                        task_id: "t1".to_string(),
                        parent_id: None,
                        rank: "a0".to_string(),
                        name: "분석".to_string(),
                        duration: 3,
                        custom_code: None,
                    },
                    DomainCommand::WbsTaskCreate {
                        task_id: "t2".to_string(),
                        parent_id: None,
                        rank: "a1".to_string(),
                        name: "개발".to_string(),
                        duration: 5,
                        custom_code: None,
                    },
                ],
            },
        )?;
        assert_eq!(init_res.applied_seq, 2);

        let before_core = svc.get_plan_core(&plan_id, &owner_id)?;
        let before_changes = svc.get_plan_changes(&plan_id, &owner_id, 0)?;
        let mut rx = svc.subscribe_plan_events();

        // 1. 정상 dryRun=true -> 시뮬레이션 수치 반환 + tx.rollback()
        let dry = svc.dry_run_plan_mutations(
            &plan_id,
            &owner_id,
            &MutationBatch {
                client_op_id: Some("dry-op-1".to_string()),
                tx_id: "tx-dry-1".to_string(),
                base_seq: 2,
                commands: vec![
                    DomainCommand::WbsTaskCreate {
                        task_id: "t3".to_string(),
                        parent_id: None,
                        rank: "a2".to_string(),
                        name: "테스트".to_string(),
                        duration: 2,
                        custom_code: Some("WBS-QA-01".to_string()),
                    },
                    DomainCommand::WbsDepAdd {
                        dependency_id: "d1".to_string(),
                        predecessor_id: "t1".to_string(),
                        successor_id: "t3".to_string(),
                        dep_type: "FS".to_string(),
                        lag: 0,
                    },
                ],
            },
        )?;
        assert!(dry.dry_run);
        assert_eq!(dry.current_seq, 2);
        assert_eq!(dry.expected_next_seq, 4);
        assert_eq!(dry.would_create, 1);
        assert_eq!(dry.would_create_deps, 1);
        assert!(dry.violations.is_empty());

        // 2. 순환 의존성 dryRun=true -> CycleDetected (409 invariant_violation)
        let cycle_err = svc.dry_run_plan_mutations(
            &plan_id,
            &owner_id,
            &MutationBatch {
                client_op_id: None,
                tx_id: "tx-dry-cycle".to_string(),
                base_seq: 2,
                commands: vec![
                    DomainCommand::WbsDepAdd {
                        dependency_id: "dc1".to_string(),
                        predecessor_id: "t1".to_string(),
                        successor_id: "t2".to_string(),
                        dep_type: "FS".to_string(),
                        lag: 0,
                    },
                    DomainCommand::WbsDepAdd {
                        dependency_id: "dc2".to_string(),
                        predecessor_id: "t2".to_string(),
                        successor_id: "t1".to_string(),
                        dep_type: "FS".to_string(),
                        lag: 0,
                    },
                ],
            },
        );
        assert!(matches!(
            cycle_err,
            Err(ServiceError::Storage(StorageError::Domain(
                DomainError::CycleDetected(_)
            )))
        ));

        // 3. INV-CLI-03 & FA-03: DB 상태, current_seq, op_logs, 이벤트 채널 모두 완전 불변
        let after_core = svc.get_plan_core(&plan_id, &owner_id)?;
        let after_changes = svc.get_plan_changes(&plan_id, &owner_id, 0)?;
        assert_eq!(before_core.current_seq, after_core.current_seq);
        assert_eq!(before_core.tasks, after_core.tasks);
        assert_eq!(before_core.dependencies, after_core.dependencies);
        assert_eq!(before_changes.op_logs, after_changes.op_logs);
        assert!(
            rx.try_recv().is_err(),
            "dryRun must never emit realtime events"
        );

        // 4. ASM-06: 8개 스레드 동시 dryRun 호출 무데드락 + 불변성 검증
        let mut handles = Vec::new();
        for idx in 0..8 {
            let svc_clone = svc.clone();
            let pid = plan_id.clone();
            let uid = owner_id.clone();
            handles.push(thread::spawn(move || {
                svc_clone.dry_run_plan_mutations(
                    &pid,
                    &uid,
                    &MutationBatch {
                        client_op_id: None,
                        tx_id: format!("tx-conc-{idx}"),
                        base_seq: 2,
                        commands: vec![DomainCommand::WbsTaskCreate {
                            task_id: format!("conc_t_{idx}"),
                            parent_id: None,
                            rank: format!("z{idx}"),
                            name: format!("병렬-{idx}"),
                            duration: 1,
                            custom_code: None,
                        }],
                    },
                )
            }));
        }
        for handle in handles {
            let res = handle.join().map_err(|_| "thread panicked")??;
            assert!(res.dry_run);
            assert_eq!(res.expected_next_seq, 3);
        }
        assert_eq!(svc.get_plan_core(&plan_id, &owner_id)?.current_seq, 2);

        // StrictReject 모드에서 stale baseSeq 충돌 검증
        let strict_err = svc.storage().dry_run_mutation_batch(
            &plan_id,
            &owner_id,
            &MutationBatch {
                client_op_id: None,
                tx_id: "tx-stale".to_string(),
                base_seq: 1,
                commands: vec![DomainCommand::WbsTaskCreate {
                    task_id: "t_stale".to_string(),
                    parent_id: None,
                    rank: "z9".to_string(),
                    name: "충돌".to_string(),
                    duration: 1,
                    custom_code: None,
                }],
            },
            ConflictPolicy::StrictReject,
            "2026-06-15T00:00:00.000Z",
        );
        assert!(matches!(strict_err, Err(StorageError::Conflict(_))));

        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        clippy::too_many_lines,
        reason = "CEGIS BL-CLI-013 proof verifies humanKey formatting, resolve, private doc 404, malformed 400, and ambiguous 409"
    )]
    fn cegis_bl_cli_013_human_key_resolve_private_doc_and_ambiguous_key(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (_dir, svc, owner_id, ws_id, plan_id) = setup_service_with_owner()?;

        // 보조 멤버 생성(타인 비공개 문서 은닉 검증용)
        let member = svc.signup(SignupInput {
            email: "member@corp.kr".to_string(),
            password: "strong-password-123".to_string(),
            display_name: "팀원".to_string(),
            invite_token: None,
            device_label: None,
            ip_address: None,
        })?;
        // 워크스페이스 및 플랜 편집자 권한 부여
        let invite_res = svc.create_invites_batch(
            &owner_id,
            &ws_id,
            &xplanner_domain::CreateInvitesInput {
                invites: vec![xplanner_domain::CreateInviteItem {
                    email: "member@corp.kr".to_string(),
                    plan_id: Some(plan_id.clone()),
                    role: "editor".to_string(),
                    member_type: Some("member".to_string()),
                    cap_cost_view: false,
                    cap_share_create: false,
                    cap_export: false,
                    cap_baseline_manage: false,
                    expires_in_days: Some(7),
                }],
            },
            None,
        )?;
        svc.accept_invite_token(&member.user.id, &invite_res[0].token, None)?;

        // WBS 트리 생성 (WBS-1, WBS-1.1, WBS-1.2, WBS-2 + customCode)
        svc.apply_plan_mutations(
            &plan_id,
            &owner_id,
            &MutationBatch {
                client_op_id: Some("hk-wbs".to_string()),
                tx_id: "tx-hk-wbs".to_string(),
                base_seq: 0,
                commands: vec![
                    DomainCommand::WbsTaskCreate {
                        task_id: "w1".to_string(),
                        parent_id: None,
                        rank: "a0".to_string(),
                        name: "1단계".to_string(),
                        duration: 5,
                        custom_code: None,
                    },
                    DomainCommand::WbsTaskCreate {
                        task_id: "w1_1".to_string(),
                        parent_id: Some("w1".to_string()),
                        rank: "a0".to_string(),
                        name: "설계".to_string(),
                        duration: 2,
                        custom_code: None,
                    },
                    DomainCommand::WbsTaskCreate {
                        task_id: "w1_2".to_string(),
                        parent_id: Some("w1".to_string()),
                        rank: "a1".to_string(),
                        name: "백엔드".to_string(),
                        duration: 3,
                        custom_code: Some("WBS-BE-01".to_string()),
                    },
                    DomainCommand::WbsTaskCreate {
                        task_id: "w2".to_string(),
                        parent_id: None,
                        rank: "a1".to_string(),
                        name: "2단계".to_string(),
                        duration: 4,
                        custom_code: None,
                    },
                ],
            },
        )?;

        let core = svc.get_plan_core(&plan_id, &owner_id)?;
        let hk_by_id: HashMap<&str, Option<&str>> = core
            .tasks
            .iter()
            .map(|t| (t.id.as_str(), t.human_key.as_deref()))
            .collect();
        assert_eq!(hk_by_id.get("w1").copied().flatten(), Some("WBS-1"));
        assert_eq!(hk_by_id.get("w1_1").copied().flatten(), Some("WBS-1.1"));
        assert_eq!(hk_by_id.get("w1_2").copied().flatten(), Some("WBS-BE-01"));
        assert_eq!(hk_by_id.get("w2").copied().flatten(), Some("WBS-2"));

        // 실행작업, RAID 6종, Intake, 공개/비공개 문서 생성
        let task = svc.create_execution_task(
            &plan_id,
            &owner_id,
            &CreateExecutionTaskInput {
                title: "API 테스트".to_string(),
                status: None,
                priority: None,
                bucket_id: None,
                rank: "a0".to_string(),
                start_date: None,
                due_date: None,
                notes: None,
            },
        )?;
        assert_eq!(task.human_key.as_deref(), Some("TASK-1"));

        let issue = svc.create_record(
            &plan_id,
            &owner_id,
            &CreateRecordInput {
                kind: "issue".to_string(),
                title: "장애".to_string(),
                status: "open".to_string(),
                severity: Some("high".to_string()),
                probability: None,
                impact_score: None,
                due_date: None,
                sections: None,
            },
        )?;
        assert_eq!(issue.human_key.as_deref(), Some("ISSUE-1"));

        let risk = svc.create_record(
            &plan_id,
            &owner_id,
            &CreateRecordInput {
                kind: "risk".to_string(),
                title: "일정 지연".to_string(),
                status: "identified".to_string(),
                severity: Some("high".to_string()),
                probability: Some(4),
                impact_score: Some(5),
                due_date: None,
                sections: None,
            },
        )?;
        assert_eq!(risk.human_key.as_deref(), Some("RISK-1"));

        let dec = svc.create_record(
            &plan_id,
            &owner_id,
            &CreateRecordInput {
                kind: "decision".to_string(),
                title: "SQLite 채택".to_string(),
                status: "accepted".to_string(),
                severity: None,
                probability: None,
                impact_score: None,
                due_date: None,
                sections: None,
            },
        )?;
        assert_eq!(dec.human_key.as_deref(), Some("DEC-1"));

        let intake = svc.create_intake(
            &plan_id,
            &owner_id,
            &CreateIntakeInput {
                title: "SSO 요청".to_string(),
                description: None,
                source: None,
                intake_type: None,
                priority: None,
                requester: None,
                target_wbs_task_id: None,
                gate_tag_type: None,
                acceptance_criteria: None,
            },
        )?;
        assert_eq!(intake.human_key.as_deref(), Some("INTAKE-1"));

        let pub_doc = svc.create_document(
            &plan_id,
            &owner_id,
            &CreateDocumentInput {
                title: "공개 회의록".to_string(),
                kind: Some("meeting".to_string()),
                visibility: Some("plan".to_string()),
                blocks: None,
                plain_text: None,
                held_at: None,
            },
        )?;
        assert_eq!(pub_doc.summary.human_key.as_deref(), Some("DOC-1"));

        let priv_doc = svc.create_document(
            &plan_id,
            &owner_id,
            &CreateDocumentInput {
                title: "개인 메모".to_string(),
                kind: Some("memo".to_string()),
                visibility: Some("private".to_string()),
                blocks: None,
                plain_text: None,
                held_at: None,
            },
        )?;
        assert_eq!(priv_doc.summary.human_key.as_deref(), Some("DOC-2"));

        let seq_before_resolve = svc.get_plan_core(&plan_id, &owner_id)?.current_seq;

        // 리졸브 검증
        assert_eq!(
            svc.resolve_plan_key(&plan_id, &owner_id, "WBS-1.1", None)?
                .entity_id,
            "w1_1"
        );
        assert_eq!(
            svc.resolve_plan_key(&plan_id, &owner_id, "WBS-BE-01", None)?
                .entity_id,
            "w1_2"
        );
        assert_eq!(
            svc.resolve_plan_key(&plan_id, &owner_id, "TASK-1", None)?
                .entity_id,
            task.id
        );
        assert_eq!(
            svc.resolve_plan_key(&plan_id, &owner_id, "ISSUE-1", None)?
                .entity_id,
            issue.id
        );
        assert_eq!(
            svc.resolve_plan_key(&plan_id, &owner_id, "RISK-1", None)?
                .entity_id,
            risk.id
        );
        assert_eq!(
            svc.resolve_plan_key(&plan_id, &owner_id, "DEC-1", None)?
                .entity_id,
            dec.id
        );
        assert_eq!(
            svc.resolve_plan_key(&plan_id, &owner_id, "INTAKE-1", None)?
                .entity_id,
            intake.id
        );
        assert_eq!(
            svc.resolve_plan_key(&plan_id, &owner_id, "DOC-1", None)?
                .entity_id,
            pub_doc.summary.id
        );
        assert_eq!(
            svc.resolve_plan_key(&plan_id, &owner_id, "DOC-2", None)?
                .entity_id,
            priv_doc.summary.id
        );

        // 타인의 private 문서는 404 NotFound로 은닉
        assert!(matches!(
            svc.resolve_plan_key(&plan_id, &member.user.id, "DOC-2", None),
            Err(ServiceError::Storage(StorageError::NotFound(_)))
        ));

        // 잘못된 형식 -> 400 validation_failed
        for bad in ["TASK-0", "TASK-012", "WBS-0.1", "12"] {
            let err = svc.resolve_plan_key(&plan_id, &owner_id, bad, None);
            assert!(
                matches!(
                    err,
                    Err(ServiceError::ValidationCode {
                        code: "validation_failed",
                        ..
                    })
                ),
                "bad key '{bad}' must return validation_failed"
            );
        }

        // FA-03: resolve는 current_seq 불변
        assert_eq!(
            svc.get_plan_core(&plan_id, &owner_id)?.current_seq,
            seq_before_resolve
        );

        // 409 ambiguous_key 검증: w2에 customCode="WBS-1.1" 지정 -> "WBS-1.1" 해석 시 w1_1(아웃라인)과 w2(customCode) 2건 충돌
        svc.apply_plan_mutations(
            &plan_id,
            &owner_id,
            &MutationBatch {
                client_op_id: Some("set-ambig".to_string()),
                tx_id: "tx-ambig".to_string(),
                base_seq: seq_before_resolve,
                commands: vec![DomainCommand::WbsTaskPatch {
                    task_id: "w2".to_string(),
                    base_row_version: 1,
                    fields: json!({ "customCode": "WBS-1.1" }),
                }],
            },
        )?;
        let ambig = svc.resolve_plan_key(&plan_id, &owner_id, "WBS-1.1", None);
        assert!(matches!(
            ambig,
            Err(ServiceError::ConflictWithDetails {
                code: "ambiguous_key",
                ..
            })
        ));

        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        clippy::too_many_lines,
        reason = "CEGIS INV-CLI-05 & FA-03 proof verifies S4 0-byte leakage isolation and maxTokens clamping"
    )]
    fn cegis_inv_cli_05_and_fa03_plan_brief_s4_zero_leakage_and_clamping(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (_dir, svc, owner_id, ws_id, plan_id) = setup_service_with_owner()?;

        // cost.view=false 일반 editor 추가
        let editor = svc.signup(SignupInput {
            email: "editor@corp.kr".to_string(),
            password: "strong-password-123".to_string(),
            display_name: "편집자".to_string(),
            invite_token: None,
            device_label: None,
            ip_address: None,
        })?;
        let inv = svc.create_invites_batch(
            &owner_id,
            &ws_id,
            &xplanner_domain::CreateInvitesInput {
                invites: vec![xplanner_domain::CreateInviteItem {
                    email: "editor@corp.kr".to_string(),
                    plan_id: Some(plan_id.clone()),
                    role: "editor".to_string(),
                    member_type: Some("member".to_string()),
                    cap_cost_view: false,
                    cap_share_create: false,
                    cap_export: false,
                    cap_baseline_manage: false,
                    expires_in_days: Some(7),
                }],
            },
            None,
        )?;
        svc.accept_invite_token(&editor.user.id, &inv[0].token, None)?;
        // 확실히 cap_cost_view=false 고정
        svc.upsert_plan_member(
            &owner_id,
            &plan_id,
            &editor.user.id,
            &UpsertPlanMemberInput {
                role: Some("editor".to_string()),
                cap_cost_view: Some(false),
                cap_baseline_approve: None,
                cap_export: None,
                cap_share_create: None,
            },
            None,
        )?;

        // WBS + 마일스톤 + 지연 작업 시드
        svc.apply_plan_mutations(
            &plan_id,
            &owner_id,
            &MutationBatch {
                client_op_id: Some("brief-wbs".to_string()),
                tx_id: "tx-brief-wbs".to_string(),
                base_seq: 0,
                commands: vec![
                    DomainCommand::WbsTaskCreate {
                        task_id: "bw1".to_string(),
                        parent_id: None,
                        rank: "a0".to_string(),
                        name: "핵심 구현".to_string(),
                        duration: 10,
                        custom_code: None,
                    },
                    DomainCommand::WbsTaskCreate {
                        task_id: "bw2".to_string(),
                        parent_id: Some("bw1".to_string()),
                        rank: "a0".to_string(),
                        name: "릴리즈 마일스톤".to_string(),
                        duration: 0,
                        custom_code: None,
                    },
                    DomainCommand::WbsTaskPatch {
                        task_id: "bw1".to_string(),
                        base_row_version: 1,
                        fields: json!({ "deadline": "2026-05-01", "percentComplete": 40.0 }),
                    },
                ],
            },
        )?;

        // 실행작업 + failed QA Gate
        let et = svc.create_execution_task(
            &plan_id,
            &owner_id,
            &CreateExecutionTaskInput {
                title: "결제 QA".to_string(),
                status: Some("blocked".to_string()),
                priority: Some("urgent".to_string()),
                bucket_id: None,
                rank: "a0".to_string(),
                start_date: None,
                due_date: Some("2026-06-01".to_string()),
                notes: None,
            },
        )?;
        let gate = svc.create_gate_tag(
            &plan_id,
            &et.id,
            &owner_id,
            &CreateGateTagInput {
                gate_type: Some("qa".to_string()),
                required_role: None,
                title: "회귀 테스트".to_string(),
                rank: "a0".to_string(),
            },
        )?;
        svc.patch_gate_tag(
            &plan_id,
            &gate.id,
            &owner_id,
            &PatchGateTagInput {
                status: "failed".to_string(),
                fail_reason: Some("결제 타임아웃 재현".to_string()),
            },
        )?;

        // RAID 리스크 + 마감 주간보고(S4 키 포함) + S4 예산/실집행/솔루션/작업원가
        svc.create_record(
            &plan_id,
            &owner_id,
            &CreateRecordInput {
                kind: "risk".to_string(),
                title: "외부 API 지연".to_string(),
                status: "identified".to_string(),
                severity: Some("high".to_string()),
                probability: Some(4),
                impact_score: Some(5),
                due_date: None,
                sections: None,
            },
        )?;
        svc.put_weekly_draft(
            &plan_id,
            &owner_id,
            &PutWeeklyDraftInput {
                status_date: "2026-06-15".to_string(),
                draft: json!({
                    "summary": "2주차 핵심 진행",
                    "budget": { "totalBudget": 500_000_000 },
                    "costActuals": [{ "amount": 50_000_000 }]
                }),
            },
        )?;
        svc.close_weekly_draft(
            &plan_id,
            &owner_id,
            &CloseWeeklyInput {
                status_date: "2026-06-15".to_string(),
                note: Some("6월 2주 마감".to_string()),
                payload: None,
            },
        )?;
        svc.upsert_finance_budget(
            &plan_id,
            &owner_id,
            &UpsertFinanceBudgetInput {
                total_budget: 100_000_000,
                target_labor_cost: 60_000_000,
                target_solution_cost: 20_000_000,
                target_expense_cost: 10_000_000,
                contingency_cost: 10_000_000,
                currency: Some("KRW".to_string()),
                cost_options: None,
            },
        )?;
        svc.create_cost_actual(
            &plan_id,
            &owner_id,
            &CreateCostActualInput {
                id: None,
                wbs_task_id: None,
                period_start: "2026-06-01".to_string(),
                period_end: "2026-06-15".to_string(),
                amount: 25_000_000,
                note: Some("6월 집행".to_string()),
            },
        )?;
        svc.create_solution(
            &plan_id,
            &owner_id,
            &CreateSolutionInput {
                id: None,
                name: "Cloud DB".to_string(),
                category: Some("cloud".to_string()),
                vendor: "AWS".to_string(),
                billing_cycle: Some("monthly".to_string()),
                unit_cost: 5_000_000,
                quantity: Some(1.0),
                total_cost: Some(5_000_000),
                start_date: None,
                end_date: None,
                assigned_resource_id: None,
                status: Some("active".to_string()),
                notes: None,
            },
        )?;

        let seq_before = svc.get_plan_core(&plan_id, &owner_id)?.current_seq;

        // 1. Owner (can_view_s4=true) -> financialSummary 포함 + 집행률 계산
        let owner_brief = svc.get_plan_brief(
            &plan_id,
            &owner_id,
            Some(4000),
            Some("wbs,tasks,risks,gates,weekly"),
        )?;
        let fin = owner_brief
            .financial_summary
            .as_ref()
            .ok_or("owner must receive financialSummary")?;
        assert_eq!(fin.total_budget, 100_000_000);
        assert_eq!(fin.actual_cost_total, 25_000_000);
        assert_eq!(fin.solution_cost_total, 5_000_000);
        assert!((fin.execution_rate_pct - 30.0).abs() < 0.01);
        assert_eq!(owner_brief.plan.overdue_count, 2);
        assert_eq!(
            owner_brief
                .execution_summary
                .as_ref()
                .map(|e| e.blocked_gates.len()),
            Some(1)
        );

        // 2. Editor (can_view_s4=false) -> INV-CLI-05: financialSummary 키 완전 생략 + 주간보고 S4 제거 (0-바이트 누출)
        let editor_brief = svc.get_plan_brief(
            &plan_id,
            &editor.user.id,
            Some(4000),
            Some("wbs,tasks,risks,gates,weekly"),
        )?;
        assert!(editor_brief.financial_summary.is_none());
        let editor_json = serde_json::to_string(&editor_brief)?;
        for forbidden in [
            "financialSummary",
            "totalBudget",
            "actualCostTotal",
            "costActuals",
            "taskCosts",
            "solutions",
            "unitCost",
            "monthlyRate",
            "budget",
            "xplan org finance",
            "xplan finance",
            "xplanner finance",
        ] {
            assert!(
                !editor_json.contains(forbidden),
                "INV-CLI-05 violation: S4 token '{forbidden}' leaked into non-S4 brief JSON: {editor_json}"
            );
        }

        // 3. maxTokens 클램프(200..=16000) 및 절단 동작 검증
        let tiny_brief = svc.get_plan_brief(&plan_id, &editor.user.id, Some(50), None)?;
        assert_eq!(tiny_brief.truncated.max_tokens, 200);
        assert!(tiny_brief.truncated.is_truncated);
        assert!(tiny_brief.truncated.omitted_items > 0);

        let huge_brief = svc.get_plan_brief(&plan_id, &editor.user.id, Some(999_999), None)?;
        assert_eq!(huge_brief.truncated.max_tokens, 16_000);

        // 4. FA-03: brief 조회는 current_seq를 절대 증가시키지 않음
        assert_eq!(
            svc.get_plan_core(&plan_id, &owner_id)?.current_seq,
            seq_before
        );

        Ok(())
    }
}
