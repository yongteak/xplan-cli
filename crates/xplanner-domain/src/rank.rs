use crate::DomainError;

/// 사전순 정렬 가능한 base-62 문자셋 (`0-9 < A-Z < a-z`).
const ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const MIN_DIGIT: u8 = ALPHABET[0];
const MAX_DIGIT: u8 = ALPHABET[ALPHABET.len() - 1];
const MID_DIGIT: u8 = ALPHABET[ALPHABET.len() / 2];

/// Fractional Indexing 기반 형제 정렬 키.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Rank(String);

impl Rank {
    /// 첫 번째 항목용 기본 정렬 키를 반환한다.
    pub fn initial() -> Self {
        Self("a0".to_string())
    }

    /// 문자열 슬라이스를 반환한다.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// 소유 문자열로 변환한다.
    pub fn into_string(self) -> String {
        self.0
    }

    /// 두 인접 키(`prev < result < next`) 사이의 새로운 정렬 키를 계산한다.
    ///
    /// - `prev = None, next = None` -> `"a0"`
    /// - `prev = Some(p), next = None` -> `p`보다 사전순으로 큰 키
    /// - `prev = None, next = Some(n)` -> `n`보다 사전순으로 작은 키
    /// - `prev = Some(p), next = Some(n)` -> `p < out < n`을 만족하는 키
    pub fn between(prev: Option<&str>, next: Option<&str>) -> Result<Self, DomainError> {
        match (prev, next) {
            (None, None) => Ok(Self::initial()),
            (Some(p), Some(n)) => {
                if p.is_empty() || n.is_empty() || p >= n {
                    return Err(DomainError::InvalidRankRange {
                        prev: Some(p.to_string()),
                        next: Some(n.to_string()),
                    });
                }
                let mid = midpoint(p.as_bytes(), n.as_bytes())?;
                Ok(Self(mid))
            }
            (Some(p), None) => {
                if p.is_empty() {
                    return Err(DomainError::InvalidRankRange {
                        prev: Some(String::new()),
                        next: None,
                    });
                }
                Ok(Self(increment_key(p.as_bytes())?))
            }
            (None, Some(n)) => {
                if n.is_empty() {
                    return Err(DomainError::InvalidRankRange {
                        prev: None,
                        next: Some(String::new()),
                    });
                }
                Ok(Self(decrement_key(n.as_bytes())?))
            }
        }
    }
}

fn digit_index(b: u8) -> Result<usize, DomainError> {
    ALPHABET
        .binary_search(&b)
        .map_err(|_| DomainError::Validation(format!("허용되지 않은 rank 문자 바이트: {b}")))
}

fn increment_key(prev: &[u8]) -> Result<String, DomainError> {
    let mut bytes = prev.to_vec();
    for i in (0..bytes.len()).rev() {
        let idx = digit_index(bytes[i])?;
        if idx + 1 < ALPHABET.len() {
            bytes[i] = ALPHABET[idx + 1];
            return String::from_utf8(bytes).map_err(|e| DomainError::Validation(e.to_string()));
        }
    }
    bytes.push(MID_DIGIT);
    String::from_utf8(bytes).map_err(|e| DomainError::Validation(e.to_string()))
}

fn decrement_key(next: &[u8]) -> Result<String, DomainError> {
    let mut bytes = next.to_vec();
    for i in (0..bytes.len()).rev() {
        let idx = digit_index(bytes[i])?;
        if idx > 0 {
            bytes[i] = ALPHABET[idx - 1];
            if bytes[i] == MIN_DIGIT {
                bytes.push(MID_DIGIT);
            }
            return String::from_utf8(bytes).map_err(|e| DomainError::Validation(e.to_string()));
        }
    }
    Err(DomainError::InvalidRankRange {
        prev: None,
        next: Some(String::from_utf8_lossy(next).into_owned()),
    })
}

fn midpoint(prev: &[u8], next: &[u8]) -> Result<String, DomainError> {
    let mut out = Vec::with_capacity(prev.len().max(next.len()) + 1);
    let mut i = 0;

    loop {
        let lo = if i < prev.len() {
            digit_index(prev[i])?
        } else {
            0
        };
        let hi = if i < next.len() {
            digit_index(next[i])?
        } else {
            ALPHABET.len()
        };

        if lo == hi {
            out.push(ALPHABET[lo]);
            i += 1;
            continue;
        }

        if hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            out.push(ALPHABET[mid]);
            break;
        }

        // 인접 문자(hi == lo + 1)인 경우: prev[i]를 채택하고 뒤 자리에서 (prev_tail .. MAX) 중간값을 찾는다.
        out.push(ALPHABET[lo]);
        i += 1;
        while i < prev.len() {
            let p_idx = digit_index(prev[i])?;
            if p_idx + 1 < ALPHABET.len() {
                let mid = p_idx + (ALPHABET.len() - p_idx) / 2;
                out.push(ALPHABET[mid]);
                return String::from_utf8(out).map_err(|e| DomainError::Validation(e.to_string()));
            }
            out.push(MAX_DIGIT);
            i += 1;
        }
        out.push(MID_DIGIT);
        break;
    }

    String::from_utf8(out).map_err(|e| DomainError::Validation(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_strictly_ordered_ranks_between_neighbors() {
        let a = Rank::between(None, None).ok();
        assert_eq!(a.as_ref().map(Rank::as_str), Some("a0"));

        let b = Rank::between(Some("a0"), None).ok();
        let c = Rank::between(Some("a0"), b.as_ref().map(Rank::as_str)).ok();
        assert!(
            a < c && c < b,
            "순서가 a < c < b여야 합니다: {a:?}, {c:?}, {b:?}"
        );

        let before_a = Rank::between(None, Some("a0")).ok();
        assert!(
            before_a < a,
            "앞쪽 삽입 키가 a보다 작아야 합니다: {before_a:?}, {a:?}"
        );
    }

    #[test]
    fn handles_tight_adjacent_ranks_repeatedly() {
        let mut right = "a1".to_string();
        for _ in 0..32 {
            let mid = Rank::between(Some("a0"), Some(&right))
                .map(Rank::into_string)
                .unwrap_or_default();
            assert!(mid.as_str() > "a0" && mid.as_str() < right.as_str());
            right = mid;
        }
    }

    #[test]
    fn rejects_inverted_range() {
        let err = Rank::between(Some("b0"), Some("a0"));
        assert!(matches!(err, Err(DomainError::InvalidRankRange { .. })));
    }
}
