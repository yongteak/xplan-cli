//! 공리계 불변식 검증기 (A2.1 WBS 비순환 포레스트, A2.2~A2.3 의존성 직교성·DAG 순환, A3.1 QA Gate Hard Lock, A3.3 RAID 곱집합, 프론트엔드 TS Enum 정합).

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::BuildHasher;

use crate::DomainError;

/// A2.1: `task_id`의 부모를 `new_parent_id`로 변경할 때 WBS 트리 순환이 생기는지 검사한다.
pub fn validate_wbs_reparent<S: BuildHasher>(
    parent_map: &HashMap<String, Option<String>, S>,
    task_id: &str,
    new_parent_id: Option<&str>,
) -> Result<(), DomainError> {
    let Some(mut cursor) = new_parent_id else {
        return Ok(());
    };
    if cursor == task_id {
        return Err(DomainError::CycleDetected(format!(
            "작업({task_id})을 자기 자신의 하위로 이동할 수 없습니다"
        )));
    }
    let mut visited = HashSet::new();
    while visited.insert(cursor) {
        if cursor == task_id {
            return Err(DomainError::CycleDetected(format!(
                "작업({task_id})을 자신의 자손 하위로 이동하면 WBS 트리 순환이 발생합니다"
            )));
        }
        match parent_map.get(cursor).and_then(|p| p.as_deref()) {
            Some(next) => cursor = next,
            None => break,
        }
    }
    Ok(())
}

/// `a`와 `b`가 WBS 트리에서 조상-자손 관계인지 판별한다(A2.2 직교성 검사).
pub fn is_ancestor_or_descendant<S: BuildHasher>(
    parent_map: &HashMap<String, Option<String>, S>,
    a: &str,
    b: &str,
) -> bool {
    is_strict_ancestor(parent_map, a, b) || is_strict_ancestor(parent_map, b, a)
}

fn is_strict_ancestor<S: BuildHasher>(
    parent_map: &HashMap<String, Option<String>, S>,
    maybe_ancestor: &str,
    node: &str,
) -> bool {
    let mut visited = HashSet::new();
    let mut cursor = parent_map.get(node).and_then(|p| p.as_deref());
    while let Some(curr) = cursor {
        if curr == maybe_ancestor {
            return true;
        }
        if !visited.insert(curr) {
            break;
        }
        cursor = parent_map.get(curr).and_then(|p| p.as_deref());
    }
    false
}

/// 지정한 `root_id`와 그 하위 모든 자손 작업 ID를 수집한다(A3.4 서브트리 연쇄 삭제용).
pub fn collect_subtree_ids<S: BuildHasher>(
    parent_map: &HashMap<String, Option<String>, S>,
    root_id: &str,
) -> HashSet<String> {
    let mut children: HashMap<&str, Vec<&str>> = HashMap::new();
    for (id, parent) in parent_map {
        if let Some(p) = parent.as_deref() {
            children.entry(p).or_default().push(id.as_str());
        }
    }

    let mut result = HashSet::new();
    let mut queue = VecDeque::new();
    if parent_map.contains_key(root_id) {
        result.insert(root_id.to_string());
        queue.push_back(root_id);
    }

    while let Some(curr) = queue.pop_front() {
        if let Some(kids) = children.get(curr) {
            for &kid in kids {
                if result.insert(kid.to_string()) {
                    queue.push_back(kid);
                }
            }
        }
    }
    result
}

/// A2.2 & A2.3: 새 의존성 간선 `(predecessor -> successor)`이
/// 자기루프, 조상-자손 직교성 위반, 또는 새 DAG 순환을 유발하는지 검증한다.
pub fn validate_new_dependency<S: BuildHasher>(
    parent_map: &HashMap<String, Option<String>, S>,
    existing_edges: &[(String, String)],
    predecessor_id: &str,
    successor_id: &str,
) -> Result<(), DomainError> {
    if predecessor_id == successor_id {
        return Err(DomainError::CycleDetected(format!(
            "자기 자신({predecessor_id})에 의존성을 연결할 수 없습니다"
        )));
    }
    if !parent_map.contains_key(predecessor_id) || !parent_map.contains_key(successor_id) {
        return Err(DomainError::Validation(
            "선행 또는 후행 WBS 작업이 존재하지 않습니다".to_string(),
        ));
    }
    if is_ancestor_or_descendant(parent_map, predecessor_id, successor_id) {
        return Err(DomainError::CycleDetected(format!(
            "조상-자손 관계({predecessor_id}, {successor_id}) 간에는 의존성을 연결할 수 없습니다 (A2.2)"
        )));
    }

    // 기존 그래프에서 successor -> ... -> predecessor 도달 가능하면 새 간선이 순환을 만든다.
    let mut adj: HashMap<&str, Vec<&str>> = HashMap::new();
    for (u, v) in existing_edges {
        adj.entry(u.as_str()).or_default().push(v.as_str());
    }

    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    queue.push_back(successor_id);
    visited.insert(successor_id);

    while let Some(curr) = queue.pop_front() {
        if curr == predecessor_id {
            return Err(DomainError::CycleDetected(format!(
                "의존성({predecessor_id} -> {successor_id}) 추가 시 일정 DAG 순환이 발생합니다 (A2.3)"
            )));
        }
        if let Some(neighbors) = adj.get(curr) {
            for &next in neighbors {
                if visited.insert(next) {
                    queue.push_back(next);
                }
            }
        }
    }

    Ok(())
}

/// 실행 작업 상태 Enum 검증 (`src/engine/types.ts` `ExecutionStatus`).
pub fn validate_execution_task_status(status: &str) -> Result<(), DomainError> {
    const ALLOWED: &[&str] = &["notStarted", "inProgress", "blocked", "done"];
    if ALLOWED.contains(&status) {
        Ok(())
    } else {
        Err(DomainError::invalid_enum("status", status, ALLOWED))
    }
}

/// 실행 작업 우선순위 Enum 검증 (`src/engine/types.ts` `ExecutionPriority`).
pub fn validate_execution_task_priority(priority: &str) -> Result<(), DomainError> {
    const ALLOWED: &[&str] = &["urgent", "important", "medium", "low"];
    if ALLOWED.contains(&priority) {
        Ok(())
    } else {
        Err(DomainError::invalid_enum("priority", priority, ALLOWED))
    }
}

/// QA Gate 유형 Enum 검증 (`src/store/gate-ops.ts` `GATE_TYPES`).
pub fn validate_gate_type(gate_type: &str) -> Result<(), DomainError> {
    const ALLOWED: &[&str] = &["qa", "spec", "uat", "security", "custom"];
    if ALLOWED.contains(&gate_type) {
        Ok(())
    } else {
        Err(DomainError::invalid_enum("gateType", gate_type, ALLOWED))
    }
}

/// QA Gate 상태 Enum 검증 (`src/store/gate-ops.ts` `GATE_STATUSES`).
pub fn validate_gate_status(status: &str) -> Result<(), DomainError> {
    const ALLOWED: &[&str] = &["unverified", "ready", "passed", "failed"];
    if ALLOWED.contains(&status) {
        Ok(())
    } else {
        Err(DomainError::invalid_enum("status", status, ALLOWED))
    }
}

/// A3.1: QA Gate FSM 전이 및 무결함 사유 법칙 검증.
///
/// - `unverified -> passed` 직행 금지 (`ready` 검수 대기 단계를 반드시 거쳐야 함, `src/store/gate-ops.ts` 정합).
/// - `failed` 전이 시 비어 있지 않은 `fail_reason` 필수.
/// - `failed` 이외 상태로 전이 시 `fail_reason`은 반드시 `None`으로 정리된다.
pub fn validate_gate_transition(
    from_status: &str,
    to_status: &str,
    fail_reason: Option<&str>,
) -> Result<Option<String>, DomainError> {
    validate_gate_status(from_status)?;
    validate_gate_status(to_status)?;

    if from_status == "unverified" && to_status == "passed" {
        return Err(DomainError::GateHardLockViolation(
            "미검증(unverified) 게이트는 검수 대기(ready) 단계를 거치지 않고 바로 통과(passed)할 수 없습니다 (A3.1)"
                .to_string(),
        ));
    }

    if to_status == "failed" {
        let trimmed = fail_reason.map_or("", str::trim);
        if trimmed.is_empty() {
            return Err(DomainError::Validation(
                "게이트 반려(failed) 시 비어 있지 않은 반려 사유(failReason)가 필수입니다 (A3.1)"
                    .to_string(),
            ));
        }
        return Ok(Some(trimmed.to_string()));
    }

    Ok(None)
}

/// A3.1: `src/store/gate-ops.ts` `settleTaskByGates` 정합 —
/// 게이트 상태 변경 이후 부모 `execution_task`가 자동 전이되어야 할 목표 상태를 반환한다.
///
/// - 게이트가 1개 이상이고 전부 `passed`이면 작업 상태를 `"done"`으로 자동 확정.
/// - 작업이 `"done"`인데 `passed`가 아닌 게이트가 하나라도 있으면 `"inProgress"`로 자동 복귀.
/// - 변경이 불필요하면 `None` 반환.
pub fn settle_task_status_by_gates(
    current_task_status: &str,
    gate_statuses: &[&str],
) -> Option<&'static str> {
    if !gate_statuses.is_empty() && gate_statuses.iter().all(|&s| s == "passed") {
        if current_task_status != "done" {
            return Some("done");
        }
        return None;
    }
    if current_task_status == "done" && gate_statuses.iter().any(|&s| s != "passed") {
        return Some("inProgress");
    }
    None
}

/// A3.1: QA Gate Hard Lock 검증 — 미통과 게이트가 있으면 실행 작업 `done` 전이를 차단한다.
pub fn validate_gate_hard_lock(
    target_task_status: &str,
    gate_statuses: &[&str],
) -> Result<(), DomainError> {
    if target_task_status == "done" && gate_statuses.iter().any(|&s| s != "passed") {
        return Err(DomainError::GateHardLockViolation(
            "모든 QA 게이트가 passed 상태여야 실행 작업을 done으로 완료할 수 있습니다 (A3.1)"
                .to_string(),
        ));
    }
    Ok(())
}

/// A3.3: RAID 기록 `(kind, status)` 곱집합 허용 상태 검증 (`src/store/record-ops.ts` `RECORD_STATUSES` 정합).
pub fn validate_record_kind_status(kind: &str, status: &str) -> Result<(), DomainError> {
    const ALLOWED_KINDS: &[&str] = &[
        "issue",
        "risk",
        "decision",
        "policy",
        "change",
        "assumption",
    ];
    let allowed: &[&str] = match kind {
        "issue" => &["open", "inProgress", "resolved", "closed"],
        "risk" => &["identified", "mitigating", "occurred", "closed"],
        "decision" => &["proposed", "accepted", "rejected", "superseded"],
        "policy" => &["proposed", "accepted", "superseded", "deprecated"],
        "change" => &["requested", "reviewing", "approved", "rejected", "applied"],
        "assumption" => &["proposed", "accepted", "rejected", "closed"],
        other => {
            return Err(DomainError::invalid_enum("kind", other, ALLOWED_KINDS));
        }
    };

    if allowed.contains(&status) {
        Ok(())
    } else {
        Err(DomainError::ValidationDetails {
            message: format!(
                "Invalid status '{status}' for record kind '{kind}'. Allowed values: {}",
                allowed.join(", ")
            ),
            field: "status".to_string(),
            allowed_values: allowed.iter().map(|s| (*s).to_string()).collect(),
            reason: format!("invalid_enum_value_for_{kind}"),
        })
    }
}

/// A3.3: RAID 상태가 종결(`closed` phase)인지 판정 (`src/store/record-ops.ts` `PHASE` 정합).
///
/// 참고: `accepted`는 `active`(유효·시행 중) 단계이므로 종결(`closed_at`) 대상이 아니다.
pub fn is_record_closed_status(status: &str) -> bool {
    matches!(
        status,
        "resolved" | "closed" | "rejected" | "superseded" | "deprecated" | "applied"
    )
}

/// 요구사항(Intake) 출처 Enum 검증 (`src/store/intake-ops.ts` `INTAKE_SOURCES`).
pub fn validate_intake_source(source: &str) -> Result<(), DomainError> {
    const ALLOWED: &[&str] = &["internal", "client", "voc", "bug", "regulation"];
    if ALLOWED.contains(&source) {
        Ok(())
    } else {
        Err(DomainError::invalid_enum("source", source, ALLOWED))
    }
}

/// 요구사항(Intake) 유형 Enum 검증 (`src/store/intake-ops.ts` `INTAKE_TYPES`).
pub fn validate_intake_type(intake_type: &str) -> Result<(), DomainError> {
    const ALLOWED: &[&str] = &["bug", "specChange", "newScope", "techDebt"];
    if ALLOWED.contains(&intake_type) {
        Ok(())
    } else {
        Err(DomainError::invalid_enum(
            "intakeType",
            intake_type,
            ALLOWED,
        ))
    }
}

/// 요구사항(Intake) 우선순위 Enum 검증 (`src/engine/types.ts` `IntakePriority`).
pub fn validate_intake_priority(priority: &str) -> Result<(), DomainError> {
    const ALLOWED: &[&str] = &["urgent", "high", "medium", "low"];
    if ALLOWED.contains(&priority) {
        Ok(())
    } else {
        Err(DomainError::invalid_enum("priority", priority, ALLOWED))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_tree() -> HashMap<String, Option<String>> {
        HashMap::from([
            ("root".to_string(), None),
            ("a".to_string(), Some("root".to_string())),
            ("b".to_string(), Some("a".to_string())),
            ("c".to_string(), Some("root".to_string())),
        ])
    }

    #[test]
    fn rejects_wbs_reparent_cycle_and_collects_subtree() {
        let tree = sample_tree();
        assert!(validate_wbs_reparent(&tree, "a", Some("b")).is_err());
        assert!(validate_wbs_reparent(&tree, "a", Some("a")).is_err());
        assert!(validate_wbs_reparent(&tree, "c", Some("a")).is_ok());

        let sub = collect_subtree_ids(&tree, "a");
        assert_eq!(sub, HashSet::from(["a".to_string(), "b".to_string()]));
    }

    #[test]
    fn rejects_ancestor_dependency_and_dag_cycle() {
        let tree = sample_tree();
        // 조상-자손 직교성 위반(A2.2)
        assert!(validate_new_dependency(&tree, &[], "root", "b").is_err());
        assert!(validate_new_dependency(&tree, &[], "b", "a").is_err());

        // 정상 간선 b -> c 후 역간선 c -> b는 순환 차단(A2.3)
        let edges = vec![("b".to_string(), "c".to_string())];
        assert!(validate_new_dependency(&tree, &edges, "c", "b").is_err());
        assert!(validate_new_dependency(&tree, &[], "b", "c").is_ok());
    }

    #[test]
    fn enforces_gate_fsm_transitions_hard_lock_and_auto_settlement() {
        assert!(validate_gate_hard_lock("done", &["passed", "ready"]).is_err());
        assert!(validate_gate_hard_lock("done", &["passed", "passed"]).is_ok());

        // unverified -> passed 직행 차단
        assert!(validate_gate_transition("unverified", "passed", None).is_err());
        // failed 전이 시 빈/공백 fail_reason 차단
        assert!(validate_gate_transition("ready", "failed", None).is_err());
        assert!(validate_gate_transition("ready", "failed", Some("   ")).is_err());
        assert_eq!(
            validate_gate_transition("ready", "failed", Some("  결함 발견  ")),
            Ok(Some("결함 발견".to_string()))
        );
        // non-failed 전이 시 fail_reason 강제 제거
        assert_eq!(
            validate_gate_transition("ready", "passed", Some("잔존하면 안 됨")),
            Ok(None)
        );
        assert_eq!(
            validate_gate_transition("passed", "unverified", None),
            Ok(None)
        );
        assert_eq!(validate_gate_transition("passed", "ready", None), Ok(None));

        // settleTaskByGates 정합
        assert_eq!(
            settle_task_status_by_gates("inProgress", &["passed", "passed"]),
            Some("done")
        );
        assert_eq!(settle_task_status_by_gates("done", &["passed"]), None);
        assert_eq!(
            settle_task_status_by_gates("done", &["passed", "failed"]),
            Some("inProgress")
        );
        assert_eq!(
            settle_task_status_by_gates("done", &["unverified"]),
            Some("inProgress")
        );
        assert_eq!(settle_task_status_by_gates("done", &[]), None);
    }

    #[test]
    fn validates_ts_aligned_enums_for_records_tasks_gates_and_intakes() {
        // RAID records exact (kind, status) pairs from src/store/record-ops.ts
        assert!(validate_record_kind_status("issue", "inProgress").is_ok());
        assert!(validate_record_kind_status("issue", "investigating").is_err());
        assert!(validate_record_kind_status("risk", "mitigating").is_ok());
        assert!(validate_record_kind_status("risk", "occurred").is_ok());
        assert!(validate_record_kind_status("risk", "monitoring").is_err());
        assert!(validate_record_kind_status("decision", "accepted").is_ok());
        assert!(validate_record_kind_status("decision", "decided").is_err());
        assert!(validate_record_kind_status("policy", "deprecated").is_ok());
        assert!(validate_record_kind_status("policy", "draft").is_err());
        assert!(validate_record_kind_status("change", "applied").is_ok());
        assert!(validate_record_kind_status("change", "implemented").is_err());
        assert!(validate_record_kind_status("assumption", "proposed").is_ok());
        assert!(validate_record_kind_status("assumption", "validated").is_err());

        assert!(is_record_closed_status("applied"));
        assert!(is_record_closed_status("deprecated"));
        assert!(!is_record_closed_status("accepted"));

        // Execution tasks
        assert!(validate_execution_task_status("notStarted").is_ok());
        assert!(validate_execution_task_status("inProgress").is_ok());
        assert!(validate_execution_task_status("todo").is_err());
        assert!(validate_execution_task_status("in_progress").is_err());
        assert!(validate_execution_task_priority("important").is_ok());
        assert!(validate_execution_task_priority("high").is_err());

        // Gate types
        for ty in ["qa", "spec", "uat", "security", "custom"] {
            assert!(validate_gate_type(ty).is_ok());
        }
        assert!(validate_gate_type("release").is_err());

        // Intakes
        for src in ["internal", "client", "voc", "bug", "regulation"] {
            assert!(validate_intake_source(src).is_ok());
        }
        assert!(validate_intake_source("external").is_err());
        for it in ["bug", "specChange", "newScope", "techDebt"] {
            assert!(validate_intake_type(it).is_ok());
        }
        assert!(validate_intake_type("defect").is_err());
    }
}
