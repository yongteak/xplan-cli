//! 인증 수단을 만들거나 바꾸는 쓰기가 같은 트랜잭션에서 다시 확인하는 전제 (`BL-QA-016`).
//!
//! 요청이 인증을 통과한 뒤에도 비밀번호 초기화는 커밋될 수 있다. 확인과 쓰기를 한 트랜잭션에
//! 두면 초기화가 먼저일 때는 쓰기가 거부되고, 쓰기가 먼저일 때는 초기화가 그 결과를 폐기한다.

use rusqlite::{params, Connection, Transaction, TransactionBehavior};

use crate::sqlite::map_sqlite_err;
use crate::StorageError;

/// 쓰기를 허가한 근거. 모든 경우에 계정이 활성 상태여야 한다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Precondition<'a> {
    /// 요청을 인증한 로그인 세션(id)이 폐기되거나 만료되지 않았다.
    SessionActive(&'a str),
    /// 요청을 인증한 PAT(id)가 폐기되거나 만료되지 않았다.
    PatActive(&'a str),
    /// 검증한 비밀번호 해시가 그대로다.
    PasswordUnchanged(&'a str),
    /// 검증한 복구 키 해시가 그대로다.
    RecoveryKeyUnchanged(&'a str),
    /// 리프레시 회전. 이전 세션(id)이 아직 유효하며 이 트랜잭션이 그 세션을 폐기한다.
    ReplacesSession(&'a str),
}

/// 확인과 쓰기 사이에 다른 프로세스가 끼어들지 못하도록 쓰기 잠금을 먼저 잡는다.
pub(crate) fn write_transaction(conn: &mut Connection) -> Result<Transaction<'_>, StorageError> {
    conn.transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sqlite_err)
}

pub(crate) fn require(
    tx: &Transaction<'_>,
    user_id: &str,
    precondition: Precondition<'_>,
    now: &str,
) -> Result<(), StorageError> {
    let holds = match precondition {
        Precondition::SessionActive(id) => tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM auth_sessions
                WHERE id = ?2 AND user_id = ?1 AND revoked_at IS NULL AND expires_at > ?3
             )",
            params![user_id, id, now],
            |r| r.get::<_, bool>(0),
        ),
        Precondition::PatActive(id) => tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM personal_access_tokens
                WHERE id = ?2 AND user_id = ?1 AND revoked_at IS NULL
                  AND (expires_at IS NULL OR expires_at > ?3)
             )",
            params![user_id, id, now],
            |r| r.get(0),
        ),
        Precondition::PasswordUnchanged(hash) => tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM users WHERE id = ?1 AND password_hash = ?2)",
            params![user_id, hash],
            |r| r.get(0),
        ),
        Precondition::RecoveryKeyUnchanged(hash) => tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM users WHERE id = ?1 AND recovery_key_hash = ?2)",
            params![user_id, hash],
            |r| r.get(0),
        ),
        Precondition::ReplacesSession(id) => tx
            .execute(
                "UPDATE auth_sessions SET revoked_at = ?3
                 WHERE id = ?2 AND user_id = ?1 AND revoked_at IS NULL AND expires_at > ?3",
                params![user_id, id, now],
            )
            .map(|changed| changed == 1),
    }
    .map_err(map_sqlite_err)?;
    let active: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM users WHERE id = ?1 AND status = 'active')",
            params![user_id],
            |r| r.get(0),
        )
        .map_err(map_sqlite_err)?;
    if holds && active {
        Ok(())
    } else {
        Err(StorageError::PreconditionFailed)
    }
}
