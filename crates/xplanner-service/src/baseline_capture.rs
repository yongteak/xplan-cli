//! Deterministic WBS schedule forward-pass and baseline snapshot auto-capture (`BL-CLI-032`).
//!
//! Computes calendar-aware task start/finish dates and summary rollups so CLI-created
//! baseline snapshots (`kind = "baseline"`) and live weekly drafts share a single,
//! frontend-compatible schedule model (`Baseline` / `BaselineTask`).

use std::collections::{HashMap, HashSet, VecDeque};

use chrono::{Datelike, Days, NaiveDate, Weekday};
use serde_json::{json, Map, Value};
use xplanner_domain::{WbsDependencyRecord, WbsTaskRecord};

const MAX_CALENDAR_SCAN_DAYS: usize = 3_660;

/// Calendar definition extracted from `plans.calendar_json` (Sunday=0 .. Saturday=6).
#[derive(Debug, Clone)]
pub(crate) struct ScheduleCalendar {
    working_days: [bool; 7],
    holidays: HashSet<NaiveDate>,
}

impl ScheduleCalendar {
    #[must_use]
    pub(crate) fn from_json(calendar: &Value) -> Self {
        let mut working_days = [false, true, true, true, true, true, false];
        if let Some(arr) = calendar
            .get("workingDays")
            .or_else(|| calendar.get("working_days"))
            .and_then(Value::as_array)
        {
            if arr.len() == 7 {
                let mut parsed = [false; 7];
                for (idx, item) in arr.iter().enumerate() {
                    parsed[idx] = item.as_bool().unwrap_or(working_days[idx]);
                }
                if parsed.iter().any(|&d| d) {
                    working_days = parsed;
                }
            }
        }
        let mut holidays = HashSet::new();
        if let Some(arr) = calendar.get("holidays").and_then(Value::as_array) {
            for item in arr {
                let raw = item
                    .as_str()
                    .or_else(|| item.get("date").and_then(Value::as_str));
                if let Some(s) = raw {
                    if let Ok(d) = NaiveDate::parse_from_str(s.trim(), "%Y-%m-%d") {
                        holidays.insert(d);
                    }
                }
            }
        }
        Self {
            working_days,
            holidays,
        }
    }

    #[must_use]
    pub(crate) fn is_working_day(&self, date: NaiveDate) -> bool {
        let idx = match date.weekday() {
            Weekday::Sun => 0,
            Weekday::Mon => 1,
            Weekday::Tue => 2,
            Weekday::Wed => 3,
            Weekday::Thu => 4,
            Weekday::Fri => 5,
            Weekday::Sat => 6,
        };
        self.working_days[idx] && !self.holidays.contains(&date)
    }

    #[must_use]
    pub(crate) fn next_working_day(&self, mut date: NaiveDate) -> NaiveDate {
        for _ in 0..MAX_CALENDAR_SCAN_DAYS {
            if self.is_working_day(date) {
                return date;
            }
            let Some(next) = date.checked_add_days(Days::new(1)) else {
                return date;
            };
            date = next;
        }
        date
    }

    #[must_use]
    pub(crate) fn add_working_days(&self, start: NaiveDate, offset: i64) -> NaiveDate {
        if offset == 0 {
            return self.next_working_day(start);
        }
        let mut current = start;
        let forward = offset > 0;
        let mut remaining = offset.unsigned_abs();
        for _ in 0..MAX_CALENDAR_SCAN_DAYS {
            if remaining == 0 {
                break;
            }
            let next = if forward {
                current.checked_add_days(Days::new(1))
            } else {
                current.checked_sub_days(Days::new(1))
            };
            let Some(day) = next else { break };
            current = day;
            if self.is_working_day(current) {
                remaining -= 1;
            }
        }
        current
    }

    #[must_use]
    pub(crate) fn working_days_inclusive(&self, start: NaiveDate, finish: NaiveDate) -> i64 {
        if finish < start {
            return 0;
        }
        let mut count = 0_i64;
        let mut cur = start;
        for _ in 0..MAX_CALENDAR_SCAN_DAYS {
            if self.is_working_day(cur) {
                count += 1;
            }
            if cur >= finish {
                break;
            }
            let Some(next) = cur.checked_add_days(Days::new(1)) else {
                break;
            };
            cur = next;
        }
        count
    }
}

/// Scheduled dates and hierarchy metadata for a single WBS task.
#[derive(Debug, Clone)]
pub(crate) struct ScheduledWbsTask {
    pub start: NaiveDate,
    pub finish: NaiveDate,
    pub duration: i64,
    pub percent_complete: f64,
    pub is_summary: bool,
    pub is_milestone: bool,
}

/// Complete computed schedule for a plan.
#[derive(Debug, Clone)]
pub(crate) struct ComputedPlanSchedule {
    pub project_start: NaiveDate,
    pub project_finish: NaiveDate,
    pub tasks: HashMap<String, ScheduledWbsTask>,
}

/// Computes a deterministic forward-pass schedule + summary rollups for active WBS tasks.
#[must_use]
#[expect(
    clippy::too_many_lines,
    reason = "self-contained topological forward pass and post-order summary rollup"
)]
pub(crate) fn compute_wbs_schedule(
    plan_start_str: &str,
    calendar_json: &Value,
    tasks: &[WbsTaskRecord],
    dependencies: &[WbsDependencyRecord],
) -> ComputedPlanSchedule {
    let cal = ScheduleCalendar::from_json(calendar_json);
    let parsed_start = NaiveDate::parse_from_str(plan_start_str.trim(), "%Y-%m-%d")
        .unwrap_or_else(|_| chrono::Utc::now().date_naive());
    let project_start = cal.next_working_day(parsed_start);

    let active: Vec<&WbsTaskRecord> = tasks.iter().filter(|t| t.deleted_seq.is_none()).collect();
    let by_id: HashMap<&str, &WbsTaskRecord> = active.iter().map(|t| (t.id.as_str(), *t)).collect();
    let mut children: HashMap<&str, Vec<&str>> = HashMap::new();
    for t in &active {
        if let Some(pid) = t.parent_id.as_deref() {
            if by_id.contains_key(pid) && pid != t.id.as_str() {
                children.entry(pid).or_default().push(t.id.as_str());
            }
        }
    }
    let summary_ids: HashSet<&str> = children.keys().copied().collect();

    let mut incoming: HashMap<&str, Vec<&WbsDependencyRecord>> = HashMap::new();
    let mut outgoing: HashMap<&str, Vec<&str>> = HashMap::new();
    let mut in_deg: HashMap<&str, usize> = active.iter().map(|t| (t.id.as_str(), 0)).collect();
    for dep in dependencies.iter().filter(|d| d.deleted_seq.is_none()) {
        if by_id.contains_key(dep.predecessor_id.as_str())
            && by_id.contains_key(dep.successor_id.as_str())
            && dep.predecessor_id != dep.successor_id
        {
            incoming
                .entry(dep.successor_id.as_str())
                .or_default()
                .push(dep);
            outgoing
                .entry(dep.predecessor_id.as_str())
                .or_default()
                .push(dep.successor_id.as_str());
            if let Some(deg) = in_deg.get_mut(dep.successor_id.as_str()) {
                *deg += 1;
            }
        }
    }

    let mut queue: VecDeque<&str> = active
        .iter()
        .filter(|t| in_deg.get(t.id.as_str()).copied().unwrap_or(0) == 0)
        .map(|t| t.id.as_str())
        .collect();
    let mut topo: Vec<&str> = Vec::with_capacity(active.len());
    let mut seen: HashSet<&str> = HashSet::with_capacity(active.len());
    while let Some(id) = queue.pop_front() {
        if !seen.insert(id) {
            continue;
        }
        topo.push(id);
        if let Some(nexts) = outgoing.get(id) {
            for &succ in nexts {
                if let Some(deg) = in_deg.get_mut(succ) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        queue.push_back(succ);
                    }
                }
            }
        }
    }
    for t in &active {
        if seen.insert(t.id.as_str()) {
            topo.push(t.id.as_str());
        }
    }

    let mut scheduled: HashMap<String, ScheduledWbsTask> = HashMap::with_capacity(active.len());
    for id in &topo {
        let Some(&task) = by_id.get(id) else { continue };
        let duration = task.duration.max(0);
        let is_summary = summary_ids.contains(id);
        let is_milestone = !is_summary && (duration == 0 || task.progress_method == "milestone");
        let mut start = project_start;
        if let Some(deps) = incoming.get(id) {
            for dep in deps {
                if let Some(pred) = scheduled.get(&dep.predecessor_id) {
                    let cand = dep_start_candidate(&cal, pred, dep, duration);
                    if cand > start {
                        start = cand;
                    }
                }
            }
        }
        if let (Some(ct), Some(cd)) = (
            task.constraint_type.as_deref(),
            task.constraint_date.as_deref(),
        ) {
            if let Ok(d) = NaiveDate::parse_from_str(cd.trim(), "%Y-%m-%d") {
                let cw = cal.next_working_day(d);
                match ct.to_ascii_uppercase().as_str() {
                    "SNET" if cw > start => start = cw,
                    "MSO" => start = cw,
                    "MFO" => start = cal.add_working_days(cw, -(duration - 1).max(0)),
                    _ => {}
                }
            }
        }
        let start = cal.next_working_day(start);
        let finish = if duration == 0 {
            start
        } else {
            cal.add_working_days(start, duration - 1)
        };
        scheduled.insert(
            task.id.clone(),
            ScheduledWbsTask {
                start,
                finish,
                duration,
                percent_complete: task.percent_complete.clamp(0.0, 100.0),
                is_summary,
                is_milestone,
            },
        );
    }

    let mut depths: Vec<(&str, usize)> = active
        .iter()
        .map(|t| (t.id.as_str(), compute_depth(t.id.as_str(), &by_id)))
        .collect();
    depths.sort_by_key(|a| std::cmp::Reverse(a.1));
    for (id, _) in depths {
        let Some(kids) = children.get(id) else {
            continue;
        };
        let (mut min_s, mut max_f) = (None::<NaiveDate>, None::<NaiveDate>);
        let (mut w_sum, mut w_tot, mut p_sum, mut p_cnt) = (0.0_f64, 0.0_f64, 0.0_f64, 0_usize);
        for &kid_id in kids {
            if let Some(k) = scheduled.get(kid_id) {
                min_s = Some(min_s.map_or(k.start, |m| m.min(k.start)));
                max_f = Some(max_f.map_or(k.finish, |m| m.max(k.finish)));
                #[expect(clippy::cast_precision_loss, reason = "duration days fit in f64")]
                let w = k.duration.max(0) as f64;
                if w > 0.0 {
                    w_sum += k.percent_complete * w;
                    w_tot += w;
                }
                p_sum += k.percent_complete;
                p_cnt += 1;
            }
        }
        if let (Some(s), Some(f)) = (min_s, max_f) {
            let pct = if w_tot > 0.0 {
                (w_sum / w_tot).clamp(0.0, 100.0)
            } else if p_cnt > 0 {
                #[expect(clippy::cast_precision_loss, reason = "child count fits in f64")]
                let avg = p_sum / (p_cnt as f64);
                avg.clamp(0.0, 100.0)
            } else {
                0.0
            };
            let dur = cal.working_days_inclusive(s, f);
            if let Some(entry) = scheduled.get_mut(id) {
                entry.start = s;
                entry.finish = f;
                entry.duration = dur;
                entry.percent_complete = (pct * 100.0).round() / 100.0;
                entry.is_summary = true;
                entry.is_milestone = false;
            }
        }
    }

    let project_finish = scheduled
        .values()
        .map(|s| s.finish)
        .max()
        .unwrap_or(project_start);
    ComputedPlanSchedule {
        project_start,
        project_finish,
        tasks: scheduled,
    }
}

fn dep_start_candidate(
    cal: &ScheduleCalendar,
    pred: &ScheduledWbsTask,
    dep: &WbsDependencyRecord,
    succ_duration: i64,
) -> NaiveDate {
    let span = (succ_duration - 1).max(0);
    match dep.dep_type.as_str() {
        "SS" => cal.add_working_days(pred.start, dep.lag),
        "FF" => cal.add_working_days(cal.add_working_days(pred.finish, dep.lag), -span),
        "SF" => cal.add_working_days(cal.add_working_days(pred.start, dep.lag), -span),
        _ => cal.add_working_days(
            pred.finish,
            if pred.duration == 0 {
                dep.lag
            } else {
                dep.lag + 1
            },
        ),
    }
}

fn compute_depth(task_id: &str, by_id: &HashMap<&str, &WbsTaskRecord>) -> usize {
    let (mut depth, mut visited, mut cur) = (0_usize, HashSet::new(), task_id);
    while visited.insert(cur) {
        let Some(p) = by_id.get(cur).and_then(|t| t.parent_id.as_deref()) else {
            break;
        };
        if !by_id.contains_key(p) {
            break;
        }
        depth += 1;
        cur = p;
    }
    depth
}

/// Returns `true` when incoming snapshot payload is empty (`null` or `{}`) and should be auto-captured.
#[must_use]
pub(crate) fn is_empty_snapshot_payload(payload: &Value) -> bool {
    match payload {
        Value::Null => true,
        Value::Object(map) => map.is_empty(),
        _ => false,
    }
}

/// Builds a frontend/EVM-compatible baseline snapshot payload (`Baseline` / `BaselineTask`).
#[must_use]
pub(crate) fn build_baseline_payload(
    plan_start_str: &str,
    calendar_json: &Value,
    tasks: &[WbsTaskRecord],
    dependencies: &[WbsDependencyRecord],
    now: &str,
) -> Value {
    let sched = compute_wbs_schedule(plan_start_str, calendar_json, tasks, dependencies);
    let mut tasks_map = Map::with_capacity(tasks.len());
    for task in tasks.iter().filter(|t| t.deleted_seq.is_none()) {
        let (start, finish, duration, pct) = match sched.tasks.get(&task.id) {
            Some(s) => (
                s.start.format("%Y-%m-%d").to_string(),
                s.finish.format("%Y-%m-%d").to_string(),
                s.duration,
                s.percent_complete,
            ),
            None => (
                sched.project_start.format("%Y-%m-%d").to_string(),
                sched.project_start.format("%Y-%m-%d").to_string(),
                task.duration,
                task.percent_complete,
            ),
        };
        tasks_map.insert(
            task.id.clone(),
            json!({
                "id": task.id, "customCode": task.custom_code, "name": task.name,
                "parentId": task.parent_id, "rank": task.rank,
                "start": start, "finish": finish, "duration": duration,
                "percentComplete": pct, "constraintType": task.constraint_type,
                "constraintDate": task.constraint_date, "deadline": task.deadline,
            }),
        );
    }
    let deps_arr: Vec<Value> = dependencies
        .iter()
        .filter(|d| d.deleted_seq.is_none())
        .map(|d| {
            json!({
                "id": d.id, "predecessorId": d.predecessor_id,
                "successorId": d.successor_id, "type": d.dep_type, "lag": d.lag,
            })
        })
        .collect();
    json!({
        "capturedAt": now,
        "projectStart": sched.project_start.format("%Y-%m-%d").to_string(),
        "projectFinish": sched.project_finish.format("%Y-%m-%d").to_string(),
        "tasks": Value::Object(tasks_map),
        "dependencies": deps_arr,
    })
}
