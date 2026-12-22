use thiserror::Error;

/// 도메인 불변식 및 모델 검증 오류.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum DomainError {
    /// Fractional Indexing 정렬 키 범위가 역전되었거나 비어 있음.
    #[error("유효하지 않은 정렬 키 범위입니다: prev={prev:?}, next={next:?}")]
    InvalidRankRange {
        prev: Option<String>,
        next: Option<String>,
    },

    /// WBS 트리 또는 선행관계 DAG 순환 감지(A2.1, A2.2).
    #[error("순환 참조가 감지되었습니다: {0}")]
    CycleDetected(String),

    /// QA Gate Hard Lock 위반(A3.1).
    #[error("미통과 QA 게이트가 존재하여 작업을 완료할 수 없습니다: {0}")]
    GateHardLockViolation(String),

    /// 일반 유효성 검사 실패.
    #[error("유효하지 않은 도메인 입력입니다: {0}")]
    Validation(String),

    /// 필드/Enum 제약 위반에 대한 구조화 검증 오류 (`field`, `allowedValues`, `reason`).
    #[error("{message}")]
    ValidationDetails {
        message: String,
        field: String,
        allowed_values: Vec<String>,
        reason: String,
    },

    /// 도메인 권한 경계 위반 (예: 비작성자의 `plan -> private` 전환, 타인 비공개 문서 접근).
    #[error("도메인 권한이 없습니다: {0}")]
    Forbidden(String),
}

impl DomainError {
    /// Enum 허용값 위반에 대한 표준 영문 메시지 및 구조화 상세 오류를 생성한다.
    #[must_use]
    pub fn invalid_enum(field: &str, value: &str, allowed: &[&str]) -> Self {
        Self::ValidationDetails {
            message: format!(
                "Invalid value '{value}' for '{field}'. Allowed values: {}",
                allowed.join(", ")
            ),
            field: field.to_string(),
            allowed_values: allowed.iter().map(|s| (*s).to_string()).collect(),
            reason: "invalid_enum_value".to_string(),
        }
    }
}
