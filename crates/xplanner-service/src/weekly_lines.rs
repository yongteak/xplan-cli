//! Domain line builders and EVM/progress helpers for live weekly report drafts (`BL-CLI-032`).

use std::collections::HashMap;

use chrono::NaiveDate;
use serde_json::{json, Map, Value};
use xplanner_domain::{
    format_intake_key, format_record_key, ExecutionTaskRecord, IntakeItem, PlanFinancialsResponse,
    PlanSnapshotRecord, RecordItem, ResourceAssignmentRecord, WbsTaskRecord,
};

use crate::baseline_capture::ComputedPlanSchedule;

pub(crate) fn select_active_baseline<'a>(
    snaps: &'a [PlanSnapshotRecord],
    active_id: Option<&str>,
) -> Option<&'a PlanSnapshotRecord> {
    if let Some(id) = active_id {
        if let Some(found) = snaps.iter().find(|s| s.id == id) {
            return Some(found);
        }
    }
    snaps.first()
}

pub(crate) fn compute_actual_progress(
    tasks: &[WbsTaskRecord],
    schedule: &ComputedPlanSchedule,
) -> f64 {
    let (mut w_sum, mut w_total, mut p_sum, mut p_cnt) = (0.0_f64, 0.0_f64, 0.0_f64, 0_usize);
    for t in tasks.iter().filter(|t| t.deleted_seq.is_none()) {
        if schedule.tasks.get(&t.id).is_some_and(|s| s.is_summary) {
            continue;
        }
        #[expect(clippy::cast_precision_loss, reason = "duration days fit in f64")]
        let w = t.duration.max(0) as f64;
        let pct = t.percent_complete.clamp(0.0, 100.0);
        if w > 0.0 {
            w_sum += pct * w;
            w_total += w;
        }
        p_sum += pct;
        p_cnt += 1;
    }
    let raw = if w_total > 0.0 {
        w_sum / w_total
    } else if p_cnt > 0 {
        #[expect(clippy::cast_precision_loss, reason = "task count fits in f64")]
        let avg = p_sum / (p_cnt as f64);
        avg
    } else {
        0.0
    };
    (raw * 100.0).round() / 100.0
}

pub(crate) fn compute_planned_progress(
    baseline_tasks: &Map<String, Value>,
    as_of: NaiveDate,
) -> f64 {
    let (mut w_sum, mut w_total) = (0.0_f64, 0.0_f64);
    for val in baseline_tasks.values() {
        let dur = val.get("duration").and_then(Value::as_f64).unwrap_or(0.0);
        if dur <= 0.0 {
            continue;
        }
        let Some(start) = val
            .get("start")
            .and_then(Value::as_str)
            .and_then(|s| NaiveDate::parse_from_str(s, "%Y-%m-%d").ok())
        else {
            continue;
        };
        let Some(finish) = val
            .get("finish")
            .and_then(Value::as_str)
            .and_then(|s| NaiveDate::parse_from_str(s, "%Y-%m-%d").ok())
        else {
            continue;
        };
        let ratio = if as_of < start {
            0.0
        } else if as_of >= finish {
            1.0
        } else {
            #[expect(clippy::cast_precision_loss, reason = "day span fits in f64")]
            let total = (finish - start).num_days().max(1) as f64;
            #[expect(clippy::cast_precision_loss, reason = "elapsed days fit in f64")]
            let elapsed = (as_of - start).num_days().max(0) as f64;
            (elapsed / total).clamp(0.0, 1.0)
        };
        w_sum += ratio * 100.0 * dur;
        w_total += dur;
    }
    if w_total <= 0.0 {
        0.0
    } else {
        ((w_sum / w_total) * 100.0).round() / 100.0
    }
}

pub(crate) fn resolve_pm_names(
    assignments: &[ResourceAssignmentRecord],
    resource_names: &HashMap<&str, &str>,
) -> (String, String) {
    let client = assignments
        .iter()
        .find(|a| {
            let r = a.project_role.to_ascii_lowercase();
            r.contains("client")
                || a.project_role.contains("고객")
                || a.project_role.contains("발주")
        })
        .and_then(|a| resource_names.get(a.resource_id.as_str()).copied())
        .unwrap_or("—")
        .to_string();
    let vendor = assignments
        .iter()
        .find(|a| a.access_role.eq_ignore_ascii_case("pm"))
        .or_else(|| assignments.first())
        .and_then(|a| resource_names.get(a.resource_id.as_str()).copied())
        .unwrap_or("—")
        .to_string();
    (client, vendor)
}

pub(crate) fn build_task_lines(
    wbs_tasks: &[WbsTaskRecord],
    exec_tasks: &[ExecutionTaskRecord],
    schedule: &ComputedPlanSchedule,
    from: NaiveDate,
    to: NaiveDate,
    completed_only: bool,
) -> Vec<Value> {
    let mut lines = Vec::new();
    for task in wbs_tasks.iter().filter(|t| t.deleted_seq.is_none()) {
        let Some(s) = schedule.tasks.get(&task.id) else {
            continue;
        };
        if s.is_summary || s.is_milestone || s.start > to || s.finish < from {
            continue;
        }
        if completed_only && s.percent_complete < 100.0 {
            continue;
        }
        let order = lines.len();
        lines.push(json!({
            "id": task.id,
            "sourceId": task.id,
            "text": format!("{} ({:.0}%)", task.name, s.percent_complete),
            "included": order < 8,
            "order": order,
            "origin": "auto",
            "finishDate": s.finish.format("%Y-%m-%d").to_string(),
        }));
    }
    for et in exec_tasks.iter().filter(|e| e.deleted_seq.is_none()) {
        let matches = if completed_only {
            et.status == "done"
        } else {
            et.status != "done"
                && et
                    .due_date
                    .as_deref()
                    .and_then(|d| NaiveDate::parse_from_str(d, "%Y-%m-%d").ok())
                    .is_none_or(|d| d >= from && d <= to)
        };
        if !matches {
            continue;
        }
        let order = lines.len();
        lines.push(json!({
            "id": et.id,
            "sourceId": et.id,
            "text": format!("[{}] {}", et.status, et.title),
            "included": order < 8,
            "order": order,
            "origin": "auto",
            "finishDate": et.due_date,
        }));
    }
    lines
}

pub(crate) fn build_agenda_lines(
    wbs_tasks: &[WbsTaskRecord],
    schedule: &ComputedPlanSchedule,
    resource_names: &HashMap<&str, &str>,
    from: NaiveDate,
    to: NaiveDate,
) -> Vec<Value> {
    let mut lines = Vec::new();
    for task in wbs_tasks.iter().filter(|t| t.deleted_seq.is_none()) {
        let Some(s) = schedule.tasks.get(&task.id) else {
            continue;
        };
        if !s.is_milestone || s.finish < from || s.finish > to {
            continue;
        }
        let done = s.percent_complete >= 100.0;
        let owner = task
            .assigned_resource_id
            .as_deref()
            .and_then(|id| resource_names.get(id).copied())
            .or(task.assignee_label.as_deref())
            .unwrap_or("—");
        let order = lines.len();
        lines.push(json!({
            "id": task.id,
            "sourceId": task.id,
            "date": s.finish.format("%Y.%m.%d").to_string(),
            "rawDate": s.finish.format("%Y-%m-%d").to_string(),
            "title": task.name,
            "owner": owner,
            "type": if done { "Done" } else { "Upcoming" },
            "status": if done { "done" } else { "upcoming" },
            "included": true,
            "order": order,
            "origin": "auto",
        }));
    }
    lines
}

pub(crate) fn build_issue_lines(
    records: &[RecordItem],
    as_of: NaiveDate,
) -> (Vec<Value>, usize, usize, usize) {
    let mut lines = Vec::new();
    let (mut open_count, mut high_risk_count, mut overdue_count) = (0_usize, 0_usize, 0_usize);
    for rec in records.iter().filter(|r| r.deleted_seq.is_none()) {
        if !matches!(rec.kind.as_str(), "issue" | "risk")
            || matches!(rec.status.as_str(), "resolved" | "closed")
        {
            continue;
        }
        open_count += 1;
        if rec.kind == "risk" && rec.severity.as_deref() == Some("high") {
            high_risk_count += 1;
        }
        let is_overdue = rec
            .due_date
            .as_deref()
            .and_then(|d| NaiveDate::parse_from_str(d, "%Y-%m-%d").ok())
            .is_some_and(|d| d < as_of);
        if is_overdue {
            overdue_count += 1;
        }
        let severity = match rec.severity.as_deref() {
            Some("high") => Some("High"),
            Some("medium") => Some("Medium"),
            Some("low") => Some("Low"),
            _ => None,
        };
        let mapped_status = if is_overdue {
            "delayed"
        } else if matches!(rec.status.as_str(), "inProgress" | "mitigating") {
            "inProgress"
        } else {
            "open"
        };
        let action = rec
            .sections
            .get("resolution")
            .or_else(|| rec.sections.get("mitigation"))
            .or_else(|| rec.sections.get("action"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let opened = rec.created_at.get(..10).unwrap_or("");
        let order = lines.len();
        lines.push(json!({
            "id": rec.id,
            "sourceId": rec.id,
            "code": format_record_key(&rec.kind, rec.seq),
            "date": opened,
            "openedDate": opened,
            "title": rec.title,
            "severity": severity,
            "owner": "—",
            "action": action,
            "status": mapped_status,
            "included": true,
            "order": order,
            "origin": "auto",
        }));
    }
    (lines, open_count, high_risk_count, overdue_count)
}

pub(crate) fn build_request_lines(intakes: &[IntakeItem]) -> Vec<Value> {
    let mut lines = Vec::new();
    for item in intakes.iter().filter(|i| i.deleted_seq.is_none()) {
        if !matches!(item.status.as_str(), "pending" | "reviewing") {
            continue;
        }
        let order = lines.len();
        lines.push(json!({
            "id": item.id,
            "sourceId": item.id,
            "code": format_intake_key(item.seq),
            "date": item.created_at.get(..10).unwrap_or(""),
            "title": item.title,
            "neededBy": "—",
            "target": item.requester.as_deref().unwrap_or("—"),
            "status": item.status,
            "impact": item.description,
            "included": true,
            "order": order,
            "origin": "auto",
        }));
    }
    lines
}

pub(crate) fn build_wbs_lines(
    tasks: &[WbsTaskRecord],
    schedule: &ComputedPlanSchedule,
    outline_map: &HashMap<String, String>,
    baseline_tasks: Option<&Map<String, Value>>,
) -> Vec<Value> {
    let mut lines = Vec::new();
    for task in tasks.iter().filter(|t| t.deleted_seq.is_none()) {
        let Some(s) = schedule.tasks.get(&task.id) else {
            continue;
        };
        let code = task
            .custom_code
            .clone()
            .or_else(|| outline_map.get(&task.id).cloned())
            .unwrap_or_else(|| task.id.clone());
        let actual_start = s.start.format("%Y-%m-%d").to_string();
        let actual_end = s.finish.format("%Y-%m-%d").to_string();
        let (plan_start, plan_end) = baseline_tasks.and_then(|bt| bt.get(&task.id)).map_or_else(
            || (actual_start.clone(), actual_end.clone()),
            |b| {
                (
                    b.get("start")
                        .and_then(Value::as_str)
                        .unwrap_or(&actual_start)
                        .to_string(),
                    b.get("finish")
                        .and_then(Value::as_str)
                        .unwrap_or(&actual_end)
                        .to_string(),
                )
            },
        );
        let order = lines.len();
        lines.push(json!({
            "id": task.id,
            "sourceId": task.id,
            "isPhase": s.is_summary,
            "code": code,
            "name": task.name,
            "planStart": plan_start,
            "planEnd": plan_end,
            "actualStart": actual_start,
            "actualEnd": actual_end,
            "progress": s.percent_complete,
            "pm": { "deliverable": task.deliverable.as_deref().unwrap_or("—"), "task": "—" },
            "design": { "deliverable": "—", "task": "—" },
            "dev": { "deliverable": "—", "task": "—" },
            "included": true,
            "order": order,
        }));
    }
    lines
}

pub(crate) fn count_qa_gates(exec_tasks: &[ExecutionTaskRecord]) -> (usize, usize, usize) {
    let (mut failed, mut ready, mut total) = (0_usize, 0_usize, 0_usize);
    for t in exec_tasks.iter().filter(|t| t.deleted_seq.is_none()) {
        for g in t.gates.iter().filter(|g| g.deleted_seq.is_none()) {
            total += 1;
            match g.status.as_str() {
                "failed" => failed += 1,
                "ready" => ready += 1,
                _ => {}
            }
        }
    }
    (failed, ready, total)
}

pub(crate) fn compute_cost_evm_json(
    fin: &PlanFinancialsResponse,
    actual_progress: f64,
    plan_progress: f64,
    has_baseline: bool,
) -> Value {
    #[expect(clippy::cast_precision_loss, reason = "currency budget fits in f64")]
    let bac = fin
        .budget
        .as_ref()
        .map_or(0.0_f64, |b| b.total_budget as f64);
    let actual_sum: i64 = fin.cost_actuals.iter().map(|c| c.amount).sum();
    let task_sum: i64 = fin.task_costs.iter().map(|c| c.actual_cost).sum();
    #[expect(clippy::cast_precision_loss, reason = "actual cost fits in f64")]
    let ac = (actual_sum + task_sum) as f64;
    if bac <= 0.0 {
        return json!({
            "available": ac > 0.0, "bac": bac, "pv": Value::Null, "ev": Value::Null,
            "ac": ac, "cpi": Value::Null, "cv": Value::Null, "eac": Value::Null,
            "etc": Value::Null, "vac": Value::Null, "vacPercent": Value::Null,
            "tcpiBac": Value::Null, "tcpiEac": Value::Null, "budgetExhausted": false,
        });
    }
    let ev = bac * (actual_progress / 100.0).clamp(0.0, 1.0);
    let pv = has_baseline.then_some(bac * (plan_progress / 100.0).clamp(0.0, 1.0));
    let cv = ev - ac;
    let cpi = (ac > 0.0 && ev > 0.0).then_some(ev / ac);
    let eac = cpi.filter(|&c| c > 0.0).map(|c| bac / c);
    let etc = eac.map(|e| e - ac);
    let vac = eac.map(|e| bac - e);
    let vac_pct = eac.map(|e| (e - bac) / bac);
    let rem_work = (bac - ev).max(0.0);
    let rem_budget = bac - ac;
    let tcpi_bac = (rem_budget > 0.0).then_some(rem_work / rem_budget);
    let tcpi_vs_eac = eac.and_then(|e| (e - ac > 0.0).then_some(rem_work / (e - ac)));
    json!({
        "available": true, "bac": bac, "pv": pv, "ev": ev, "ac": ac,
        "cpi": cpi, "cv": cv, "eac": eac, "etc": etc, "vac": vac,
        "vacPercent": vac_pct, "tcpiBac": tcpi_bac, "tcpiEac": tcpi_vs_eac,
        "budgetExhausted": rem_work > 0.0 && rem_budget <= 0.0,
    })
}
