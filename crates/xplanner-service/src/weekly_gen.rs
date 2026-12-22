//! Live Weekly Report Draft Generator (`BL-CLI-032`, Improvement ⑦).
//!
//! Aggregates live WBS progress, milestones, execution tasks, QA gates, open RAID
//! issues/risks, intakes, and optional S4 EVM financials into a `WeeklyReportDraft`
//! JSON payload matching `src/engine/types.ts`. Enforces `INV-CLI-05` 0-byte S4
//! redaction whenever the actor lacks `cost.view`.

use std::collections::HashMap;

use chrono::{Datelike, Days, NaiveDate, Utc};
use serde_json::{json, Map, Value};
use uuid::Uuid;
use xplanner_domain::{compute_wbs_outline_keys, redact_s4_financial_json};
use xplanner_storage::StorageError;

use crate::baseline_capture::compute_wbs_schedule;
use crate::weekly_lines::{
    build_agenda_lines, build_issue_lines, build_request_lines, build_task_lines, build_wbs_lines,
    compute_actual_progress, compute_cost_evm_json, compute_planned_progress, count_qa_gates,
    resolve_pm_names, select_active_baseline,
};
use crate::{AppService, ServiceError};

impl AppService {
    /// Generates a live `WeeklyReportDraft`-compatible JSON object for `status_date`
    /// without mutating `plans.current_seq` (`FA-03`).
    ///
    /// # Errors
    /// Returns `NotFound` if the actor cannot read the plan, `ValidationWithDetails`
    /// if `status_date` is not a valid `YYYY-MM-DD` date, or `Storage` on DB failure.
    #[expect(
        clippy::too_many_lines,
        reason = "orchestrates read-only aggregation across all live plan domains with strict S4 isolation"
    )]
    pub fn generate_weekly_draft(
        &self,
        plan_id: &str,
        status_date: Option<&str>,
        user_id: &str,
        author_name: Option<&str>,
    ) -> Result<Value, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now_rfc3339 = Utc::now().to_rfc3339();
        let can_view_s4 = ctx.can_view_s4_financials(&now_rfc3339);

        let core = self
            .storage
            .get_plan_core(plan_id, user_id, ctx)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!("plan={plan_id}")))
            })?;

        let raw_date = status_date
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&core.plan.status_date);
        let as_of = NaiveDate::parse_from_str(raw_date, "%Y-%m-%d").map_err(|_| {
            ServiceError::validation_detail(
                "statusDate",
                "invalid_date_format",
                None,
                format!("Invalid statusDate '{raw_date}'. Expected ISO date YYYY-MM-DD"),
            )
        })?;
        let status_date_str = as_of.format("%Y-%m-%d").to_string();

        let (week_start, week_end) = week_range(as_of);
        let prev_start = sub_days(week_start, 7);
        let prev_end = sub_days(week_start, 1);
        let next_start = add_days(week_end, 1);
        let next_end = add_days(week_end, 7);

        let schedule = compute_wbs_schedule(
            &core.plan.start_date,
            &core.calendar,
            &core.tasks,
            &core.dependencies,
        );
        let outline_tuples: Vec<(String, Option<String>, String)> = core
            .tasks
            .iter()
            .map(|t| (t.id.clone(), t.parent_id.clone(), t.rank.clone()))
            .collect();
        let outline_map = compute_wbs_outline_keys(&outline_tuples);

        let baseline_snaps = self
            .storage
            .list_plan_snapshots(plan_id, Some("baseline"))?;
        let active_baseline =
            select_active_baseline(&baseline_snaps, core.plan.active_baseline_id.as_deref());
        let baseline_tasks = active_baseline
            .and_then(|s| s.payload.get("tasks"))
            .and_then(Value::as_object);
        let has_baseline = baseline_tasks.is_some_and(|m| !m.is_empty());

        let actual_progress = compute_actual_progress(&core.tasks, &schedule);
        let plan_progress = baseline_tasks.map_or(0.0, |bt| compute_planned_progress(bt, as_of));

        let exec_tasks = self.storage.list_execution_tasks(plan_id)?;
        let records = self.storage.list_records(plan_id)?;
        let intakes = self.storage.list_intakes(plan_id)?;
        let assignments = self.storage.list_resource_assignments(plan_id)?;
        let resources = self
            .storage
            .list_workspace_resources(&core.plan.workspace_id)
            .unwrap_or_default();
        let resource_names: HashMap<&str, &str> = resources
            .iter()
            .map(|r| (r.id.as_str(), r.display_name.as_str()))
            .collect();

        let (client_pm, vendor_pm) = resolve_pm_names(&assignments, &resource_names);
        let author = author_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| {
                self.storage
                    .find_user_by_id(user_id)
                    .ok()
                    .flatten()
                    .map(|u| u.profile.display_name)
            })
            .unwrap_or_else(|| "PM".to_string());

        let prev_tasks = build_task_lines(
            &core.tasks,
            &exec_tasks,
            &schedule,
            prev_start,
            prev_end,
            true,
        );
        let current_tasks = build_task_lines(
            &core.tasks,
            &exec_tasks,
            &schedule,
            week_start,
            week_end,
            false,
        );
        let next_tasks = build_task_lines(
            &core.tasks,
            &exec_tasks,
            &schedule,
            next_start,
            next_end,
            false,
        );
        let agendas = build_agenda_lines(
            &core.tasks,
            &schedule,
            &resource_names,
            week_start,
            next_end,
        );
        let (issues, open_issue_count, high_risk_count, overdue_issue_count) =
            build_issue_lines(&records, as_of);
        let requests = build_request_lines(&intakes);
        let wbs = build_wbs_lines(&core.tasks, &schedule, &outline_map, baseline_tasks);
        let (failed_gates, ready_gates, total_gates) = count_qa_gates(&exec_tasks);

        let schedule_verdict =
            compute_schedule_verdict(has_baseline, plan_progress, actual_progress);
        let quality_verdict = if failed_gates > 0 {
            "critical"
        } else if ready_gates > 0 {
            "watch"
        } else {
            "normal"
        };
        let raid_verdict = if overdue_issue_count > 0 || high_risk_count > 0 {
            "critical"
        } else if open_issue_count > 0 {
            "watch"
        } else {
            "normal"
        };

        let mut veto_reasons = Vec::new();
        if failed_gates > 0 {
            veto_reasons.push(format!("{failed_gates} QA gate(s) failed (Hard Lock)"));
        }
        if overdue_issue_count > 0 {
            veto_reasons.push(format!("{overdue_issue_count} overdue open RAID item(s)"));
        }

        // S4 EVM Cost — strictly computed ONLY when actor has `cost.view` (INV-CLI-05).
        let (cost_evm_opt, cost_verdict_opt) = if can_view_s4 {
            let fin = self.storage.get_plan_financials(plan_id)?;
            let evm = compute_cost_evm_json(&fin, actual_progress, plan_progress, has_baseline);
            let cv = evm
                .get("cpi")
                .and_then(Value::as_f64)
                .map(|cpi| {
                    if cpi < 0.85 {
                        "critical"
                    } else if cpi < 0.95 {
                        "watch"
                    } else {
                        "normal"
                    }
                })
                .or(Some("normal"));
            (Some(evm), cv)
        } else {
            (None, None)
        };

        let overall_verdict = compute_overall_verdict(
            has_baseline,
            schedule_verdict,
            quality_verdict,
            raid_verdict,
            cost_verdict_opt,
        );
        let status_summary = build_status_summary(
            has_baseline,
            plan_progress,
            actual_progress,
            failed_gates,
            open_issue_count,
        );
        let aging_note = if overdue_issue_count > 0 {
            format!("{overdue_issue_count} overdue issue(s) require recovery action.")
        } else if open_issue_count > 0 {
            format!("{open_issue_count} open RAID item(s) tracked; none overdue.")
        } else {
            "No open RAID issues.".to_string()
        };

        let mut domain_verdicts = Map::new();
        domain_verdicts.insert("schedule".to_string(), json!(schedule_verdict));
        domain_verdicts.insert("quality".to_string(), json!(quality_verdict));
        domain_verdicts.insert("raid".to_string(), json!(raid_verdict));
        if let Some(cv) = cost_verdict_opt {
            domain_verdicts.insert("cost".to_string(), json!(cv));
        }

        let mut facts = Map::new();
        facts.insert("statusDate".to_string(), json!(status_date_str));
        facts.insert("planProgress".to_string(), json!(plan_progress));
        facts.insert("actualProgress".to_string(), json!(actual_progress));
        facts.insert("hasBaseline".to_string(), json!(has_baseline));
        facts.insert(
            "quality".to_string(),
            json!({ "totalGates": total_gates, "readyGates": ready_gates, "failedGates": failed_gates }),
        );
        facts.insert(
            "raid".to_string(),
            json!({ "openIssues": open_issue_count, "highRisks": high_risk_count, "overdueIssues": overdue_issue_count }),
        );
        facts.insert(
            "intakes".to_string(),
            json!({ "pendingCount": requests.len() }),
        );
        if let Some(ref evm) = cost_evm_opt {
            facts.insert("costEvm".to_string(), evm.clone());
        }

        let week_of_month = (as_of.day() - 1) / 7 + 1;
        let week_label = format!("{}월 {}주차", as_of.month(), week_of_month);
        let period_label = format!(
            "{} ~ {}",
            week_start.format("%Y.%m.%d"),
            week_end.format("%Y.%m.%d")
        );
        let report_no = format!("WR-{}-01", as_of.format("%Y%m%d"));
        let project_period = format!(
            "{} ~ {}",
            schedule.project_start.format("%Y.%m.%d"),
            schedule.project_finish.format("%Y.%m.%d")
        );

        let mut draft = Map::new();
        draft.insert(
            "id".to_string(),
            json!(format!("wdraft_{}", Uuid::now_v7())),
        );
        draft.insert("statusDate".to_string(), json!(status_date_str));
        draft.insert("version".to_string(), json!(1));
        draft.insert("createdAt".to_string(), json!(now_rfc3339));
        draft.insert("updatedAt".to_string(), json!(now_rfc3339));
        draft.insert(
            "title".to_string(),
            json!(format!("{week_label} 주간 보고")),
        );
        draft.insert("weekLabel".to_string(), json!(week_label));
        draft.insert("periodLabel".to_string(), json!(period_label));
        draft.insert("asOfDate".to_string(), json!(status_date_str));
        draft.insert("reportNo".to_string(), json!(report_no));
        draft.insert("projectName".to_string(), json!(core.plan.name));
        draft.insert("projectPeriod".to_string(), json!(project_period));
        draft.insert("clientPm".to_string(), json!(client_pm));
        draft.insert("vendorPm".to_string(), json!(vendor_pm));
        draft.insert("author".to_string(), json!(author));
        draft.insert(
            "sections".to_string(),
            json!({ "cost": can_view_s4, "wbs": true, "history": true }),
        );
        draft.insert("planProgress".to_string(), json!(plan_progress));
        draft.insert("actualProgress".to_string(), json!(actual_progress));
        draft.insert("hasBaseline".to_string(), json!(has_baseline));
        draft.insert("computedVerdict".to_string(), json!(overall_verdict));
        draft.insert("statusVerdict".to_string(), json!(overall_verdict));
        draft.insert("verdictEdited".to_string(), json!(false));
        draft.insert("statusSummary".to_string(), json!(status_summary));
        draft.insert("statusSummaryEdited".to_string(), json!(false));
        draft.insert("weekMemo".to_string(), json!(""));
        draft.insert("costSectionOmitted".to_string(), json!(!can_view_s4));
        if let Some(evm) = cost_evm_opt {
            draft.insert("costEvm".to_string(), evm);
        }
        draft.insert(
            "prevTasksRange".to_string(),
            json!(fmt_short_range(prev_start, prev_end)),
        );
        draft.insert(
            "currentTasksRange".to_string(),
            json!(fmt_short_range(week_start, week_end)),
        );
        draft.insert(
            "nextTasksRange".to_string(),
            json!(fmt_short_range(next_start, next_end)),
        );
        draft.insert("prevTasks".to_string(), Value::Array(prev_tasks));
        draft.insert("currentTasks".to_string(), Value::Array(current_tasks));
        draft.insert("nextTasks".to_string(), Value::Array(next_tasks));
        draft.insert("agendas".to_string(), Value::Array(agendas));
        draft.insert("issues".to_string(), Value::Array(issues));
        draft.insert("requests".to_string(), Value::Array(requests));
        draft.insert("wbs".to_string(), Value::Array(wbs));
        draft.insert("agingNote".to_string(), json!(aging_note));
        draft.insert("domainVerdicts".to_string(), Value::Object(domain_verdicts));
        draft.insert("vetoReasons".to_string(), json!(veto_reasons));
        draft.insert("facts".to_string(), Value::Object(facts));

        let mut result = Value::Object(draft);
        if !can_view_s4 {
            // Defense-in-depth 0-byte S4 redaction (INV-CLI-05).
            redact_s4_financial_json(&mut result);
        }
        Ok(result)
    }
}

fn week_range(as_of: NaiveDate) -> (NaiveDate, NaiveDate) {
    let offset = u64::from(as_of.weekday().num_days_from_monday());
    let start = as_of.checked_sub_days(Days::new(offset)).unwrap_or(as_of);
    (start, add_days(start, 6))
}

fn add_days(d: NaiveDate, n: u64) -> NaiveDate {
    d.checked_add_days(Days::new(n)).unwrap_or(d)
}

fn sub_days(d: NaiveDate, n: u64) -> NaiveDate {
    d.checked_sub_days(Days::new(n)).unwrap_or(d)
}

fn fmt_short_range(start: NaiveDate, end: NaiveDate) -> String {
    format!("{} ~ {}", start.format("%m/%d"), end.format("%m/%d"))
}

fn compute_schedule_verdict(
    has_baseline: bool,
    plan_progress: f64,
    actual_progress: f64,
) -> &'static str {
    if !has_baseline {
        return "normal";
    }
    let delta = actual_progress - plan_progress;
    if delta < -15.0 {
        "critical"
    } else if delta < -5.0 {
        "watch"
    } else {
        "normal"
    }
}

fn compute_overall_verdict(
    has_baseline: bool,
    schedule: &'static str,
    quality: &'static str,
    raid: &'static str,
    cost: Option<&'static str>,
) -> &'static str {
    let all = [Some(schedule), Some(quality), Some(raid), cost];
    if all.contains(&Some("critical")) {
        "critical"
    } else if all.contains(&Some("watch")) {
        "watch"
    } else if !has_baseline {
        "unknown"
    } else {
        "normal"
    }
}

fn build_status_summary(
    has_baseline: bool,
    plan_progress: f64,
    actual_progress: f64,
    failed_gates: usize,
    open_issues: usize,
) -> String {
    if has_baseline {
        format!(
            "Plan {plan_progress:.1}% vs Actual {actual_progress:.1}% | Failed QA Gates {failed_gates} | Open RAID {open_issues}"
        )
    } else {
        format!(
            "Actual {actual_progress:.1}% (no baseline) | Failed QA Gates {failed_gates} | Open RAID {open_issues}"
        )
    }
}
