//! `xplan gc-blobs` / `xplan db gc-blobs` implementation (`BL-CLI-004`).
//!
//! Deletes storage objects (`local` or `s3`) for soft-deleted attachments
//! (`deleted_seq IS NOT NULL`) past the grace period, and records
//! `attachments.purged_at` only for rows whose blob deletion succeeded
//! (fail-fast and partial-failure safe).

use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration, Utc};
use rusqlite::{params, Connection, OpenFlags};
use thiserror::Error;
use xplanner_blob::{BlobStore, LocalThumbCache, StorageKey};

/// Errors produced by `gc-blobs`.
#[derive(Debug, Error)]
pub(crate) enum GcBlobsError {
    #[error("Invalid argument: {0}")]
    InvalidArg(String),

    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("Failed to purge {failed} attachment blob(s): {summary}")]
    PartialFailure { failed: usize, summary: String },
}

/// Execution options for `gc-blobs`.
#[derive(Debug, Clone)]
pub(crate) struct GcBlobsOptions {
    pub grace_duration: Duration,
    pub dry_run: bool,
    pub limit: usize,
    pub thumb_cache_dir: Option<PathBuf>,
}

/// Candidate soft-deleted attachment eligible for blob garbage collection.
#[derive(Debug, Clone)]
struct CandidateAttachment {
    id: String,
    storage_key: String,
    sha256: String,
    byte_size: u64,
    deleted_at: String,
}

/// Summary report returned by `gc-blobs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GcBlobsReport {
    pub dry_run: bool,
    pub cutoff_utc: String,
    pub scanned: usize,
    pub purged: usize,
    pub purged_thumbs: usize,
    pub already_missing: usize,
    pub failed: usize,
    pub reclaimed_bytes: u64,
    pub errors: Vec<String>,
}

/// Purges expired soft-deleted blobs using the configured SQLite database and `BlobStore`.
pub(crate) fn run_gc_blobs_on_sqlite(
    sqlite_path: &Path,
    busy_timeout_ms: u64,
    blob_store: &dyn BlobStore,
    opts: &GcBlobsOptions,
) -> Result<GcBlobsReport, GcBlobsError> {
    let conn = Connection::open_with_flags(
        sqlite_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(std::time::Duration::from_millis(busy_timeout_ms))?;
    run_gc_blobs_with_conn(&conn, blob_store, opts, Utc::now())
}

/// Purges expired soft-deleted blobs using an open SQLite connection and `BlobStore`.
///
/// Invariants:
/// 1. Never touch rows with `deleted_seq IS NULL` (active) or `purged_at IS NOT NULL` (already purged).
/// 2. Never touch rows with `deleted_at > now - grace_duration` (still within grace period).
/// 3. When `dry_run == true`, perform neither blob deletion nor `purged_at` DB updates.
/// 4. Record `purged_at` only after `blob_store.delete(&key)` returns `Ok(_)`.
pub(crate) fn run_gc_blobs_with_conn(
    conn: &Connection,
    blob_store: &dyn BlobStore,
    opts: &GcBlobsOptions,
    now: DateTime<Utc>,
) -> Result<GcBlobsReport, GcBlobsError> {
    if opts.limit == 0 {
        return Err(GcBlobsError::InvalidArg(
            "--limit must be at least 1".to_string(),
        ));
    }

    let cutoff = now - opts.grace_duration;
    let eligible =
        query_eligible_candidates(conn, blob_store.provider().as_str(), cutoff, opts.limit)?;

    let mut report = GcBlobsReport {
        dry_run: opts.dry_run,
        cutoff_utc: cutoff.to_rfc3339(),
        scanned: eligible.len(),
        purged: 0,
        purged_thumbs: 0,
        already_missing: 0,
        failed: 0,
        reclaimed_bytes: 0,
        errors: Vec::new(),
    };

    if opts.dry_run {
        for item in &eligible {
            report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(item.byte_size);
        }
        return Ok(report);
    }

    let thumb_cache = opts.thumb_cache_dir.as_deref().map(LocalThumbCache::new);
    let purged_at = now.to_rfc3339();
    for item in eligible {
        purge_single_candidate(
            conn,
            blob_store,
            thumb_cache.as_ref(),
            &item,
            &purged_at,
            &mut report,
        );
    }
    Ok(report)
}

fn query_eligible_candidates(
    conn: &Connection,
    provider_str: &str,
    cutoff: DateTime<Utc>,
    limit: usize,
) -> Result<Vec<CandidateAttachment>, GcBlobsError> {
    let mut stmt = conn.prepare(
        "SELECT
             a.id,
             a.storage_key,
             a.sha256,
             a.byte_size,
             COALESCE(
                 (SELECT pol.created_at
                  FROM plan_op_logs pol
                  WHERE pol.plan_id = a.plan_id AND pol.seq = a.deleted_seq
                  LIMIT 1),
                 a.created_at
             ) AS deleted_at
         FROM attachments a
         WHERE a.deleted_seq IS NOT NULL
           AND a.purged_at IS NULL
           AND a.storage_provider = ?1
         ORDER BY a.deleted_seq ASC, a.id ASC",
    )?;

    let rows = stmt.query_map(params![provider_str], |row| {
        let byte_size_i64: i64 = row.get(3)?;
        Ok(CandidateAttachment {
            id: row.get(0)?,
            storage_key: row.get(1)?,
            sha256: row.get(2)?,
            byte_size: u64::try_from(byte_size_i64).unwrap_or(0),
            deleted_at: row.get(4)?,
        })
    })?;

    let mut eligible = Vec::new();
    for row_res in rows {
        let candidate = row_res?;
        if is_past_cutoff(&candidate.deleted_at, cutoff) {
            eligible.push(candidate);
            if eligible.len() >= limit {
                break;
            }
        }
    }
    Ok(eligible)
}

fn purge_single_candidate(
    conn: &Connection,
    blob_store: &dyn BlobStore,
    thumb_cache: Option<&LocalThumbCache>,
    item: &CandidateAttachment,
    purged_at: &str,
    report: &mut GcBlobsReport,
) {
    let key = match StorageKey::parse(&item.storage_key) {
        Ok(k) => k,
        Err(err) => {
            report.failed += 1;
            report.errors.push(format!(
                "attachment_id={} invalid storage_key={}: {err}",
                item.id, item.storage_key
            ));
            return;
        }
    };

    match blob_store.delete(&key) {
        Ok(existed) => {
            // Record purged_at in SQLite only after confirming blob deletion succeeded.
            let updated = conn.execute(
                "UPDATE attachments
                 SET purged_at = ?1
                 WHERE id = ?2
                   AND deleted_seq IS NOT NULL
                   AND purged_at IS NULL",
                params![purged_at, &item.id],
            );
            match updated {
                Ok(_) => {
                    report.purged += 1;
                    if !existed {
                        report.already_missing += 1;
                    }
                    report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(item.byte_size);
                    if let Some(cache) = thumb_cache {
                        let remaining: i64 = conn
                            .query_row(
                                "SELECT COUNT(*) FROM attachments WHERE sha256 = ?1 AND purged_at IS NULL",
                                params![&item.sha256],
                                |r| r.get(0),
                            )
                            .unwrap_or(1);
                        if remaining == 0 {
                            if let Ok(removed) = cache.purge_for_hash(&item.sha256) {
                                report.purged_thumbs += removed;
                            }
                        }
                    }
                }
                Err(err) => {
                    report.failed += 1;
                    report.errors.push(format!(
                        "attachment_id={} failed to update purged_at in DB: {err}",
                        item.id
                    ));
                }
            }
        }
        Err(err) => {
            // Never record purged_at on blob delete failure so the next GC pass can safely retry.
            report.failed += 1;
            report.errors.push(format!(
                "attachment_id={} key={} delete failed: {err}",
                item.id, item.storage_key
            ));
        }
    }
}

fn is_past_cutoff(deleted_at: &str, cutoff: DateTime<Utc>) -> bool {
    match DateTime::parse_from_rfc3339(deleted_at) {
        Ok(parsed) => parsed.with_timezone(&Utc) <= cutoff,
        Err(_) => false,
    }
}

/// Returns an error if any attachment failed to purge so the CLI exits non-zero.
pub(crate) fn ensure_no_failures(report: &GcBlobsReport) -> Result<(), GcBlobsError> {
    if report.failed == 0 {
        return Ok(());
    }
    let summary = report.errors.join("; ");
    Err(GcBlobsError::PartialFailure {
        failed: report.failed,
        summary,
    })
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;
    use xplanner_blob::{BlobError, LocalFsBlobStore, StoredObject};
    use xplanner_domain::StorageProvider;

    use super::*;

    fn setup_test_db() -> Result<Connection, rusqlite::Error> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(
            "CREATE TABLE plan_op_logs (
                 plan_id TEXT NOT NULL,
                 seq INTEGER NOT NULL,
                 created_at TEXT NOT NULL
             );
             CREATE TABLE attachments (
                 id TEXT PRIMARY KEY,
                 plan_id TEXT NOT NULL,
                 entity_type TEXT NOT NULL,
                 entity_id TEXT NOT NULL,
                 storage_provider TEXT NOT NULL,
                 storage_bucket TEXT NULL,
                 storage_key TEXT NOT NULL UNIQUE,
                 original_name TEXT NOT NULL,
                 mime_type TEXT NOT NULL,
                 byte_size INTEGER NOT NULL,
                 sha256 TEXT NOT NULL,
                 uploaded_by TEXT NULL,
                 updated_seq INTEGER NOT NULL DEFAULT 0,
                 deleted_seq INTEGER NULL,
                 purged_at TEXT NULL,
                 created_at TEXT NOT NULL
             );",
        )?;
        Ok(conn)
    }

    struct SeedAttachment<'a> {
        id: &'a str,
        storage_key: &'a str,
        byte_size: i64,
        deleted_seq: Option<i64>,
        deleted_at_op_log: Option<&'a str>,
    }

    struct SeedFixture {
        conn: Connection,
        active: StoredObject,
        recent_del: StoredObject,
        expired_1: StoredObject,
        expired_2: StoredObject,
    }

    fn insert_attachment(
        conn: &Connection,
        row: &SeedAttachment<'_>,
    ) -> Result<(), rusqlite::Error> {
        conn.execute(
            "INSERT INTO attachments (
                 id, plan_id, entity_type, entity_id, storage_provider, storage_bucket,
                 storage_key, original_name, mime_type, byte_size, sha256,
                 uploaded_by, updated_seq, deleted_seq, purged_at, created_at
             ) VALUES (?1, 'plan1', 'document', 'doc1', 'local', NULL, ?2, 'a.bin',
                       'application/octet-stream', ?3, 'deadbeef', NULL, 1, ?4, NULL, '2026-12-01T00:00:00Z')",
            params![row.id, row.storage_key, row.byte_size, row.deleted_seq],
        )?;
        if let (Some(seq), Some(ts)) = (row.deleted_seq, row.deleted_at_op_log) {
            conn.execute(
                "INSERT INTO plan_op_logs (plan_id, seq, created_at) VALUES ('plan1', ?1, ?2)",
                params![seq, ts],
            )?;
        }
        Ok(())
    }

    #[derive(Debug)]
    struct FailingOnKeyStore {
        inner: LocalFsBlobStore,
        fail_key: String,
    }

    impl BlobStore for FailingOnKeyStore {
        fn provider(&self) -> StorageProvider {
            StorageProvider::Local
        }
        fn bucket(&self) -> Option<&str> {
            None
        }
        fn prefix(&self) -> Option<&str> {
            None
        }
        fn put(&self, plan_id: &str, bytes: &[u8]) -> Result<StoredObject, BlobError> {
            self.inner.put(plan_id, bytes)
        }
        fn get(&self, key: &StorageKey) -> Result<Vec<u8>, BlobError> {
            self.inner.get(key)
        }
        fn delete(&self, key: &StorageKey) -> Result<bool, BlobError> {
            if key.as_str() == self.fail_key {
                return Err(BlobError::HttpStatus {
                    status: 503,
                    operation: "DELETE".to_string(),
                    key: key.as_str().to_string(),
                    body: "ServiceUnavailable".to_string(),
                });
            }
            self.inner.delete(key)
        }
        fn exists(&self, key: &StorageKey) -> Result<bool, BlobError> {
            self.inner.exists(key)
        }
    }

    fn seed_fixture(store: &LocalFsBlobStore) -> Result<SeedFixture, Box<dyn std::error::Error>> {
        let conn = setup_test_db()?;
        let active = store.put("plan1", b"active-data")?;
        let recent_del = store.put("plan1", b"recent-del-data")?;
        let expired_1 = store.put("plan1", b"expired-one-12345")?;
        let expired_2 = store.put("plan1", b"expired-two-67890")?;

        insert_attachment(
            &conn,
            &SeedAttachment {
                id: "att_active",
                storage_key: &active.storage_key,
                byte_size: i64::try_from(active.byte_size)?,
                deleted_seq: None,
                deleted_at_op_log: None,
            },
        )?;
        insert_attachment(
            &conn,
            &SeedAttachment {
                id: "att_recent",
                storage_key: &recent_del.storage_key,
                byte_size: i64::try_from(recent_del.byte_size)?,
                deleted_seq: Some(10),
                deleted_at_op_log: Some("2026-12-19T12:00:00Z"),
            },
        )?;
        insert_attachment(
            &conn,
            &SeedAttachment {
                id: "att_exp1",
                storage_key: &expired_1.storage_key,
                byte_size: i64::try_from(expired_1.byte_size)?,
                deleted_seq: Some(5),
                deleted_at_op_log: Some("2026-12-10T00:00:00Z"),
            },
        )?;
        insert_attachment(
            &conn,
            &SeedAttachment {
                id: "att_exp2",
                storage_key: &expired_2.storage_key,
                byte_size: i64::try_from(expired_2.byte_size)?,
                deleted_seq: Some(6),
                deleted_at_op_log: Some("2026-12-11T00:00:00Z"),
            },
        )?;
        Ok(SeedFixture {
            conn,
            active,
            recent_del,
            expired_1,
            expired_2,
        })
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test uses ? for setup and assertions for GC dry-run invariant"
    )]
    fn gc_blobs_dry_run_preserves_files_and_respects_grace_period(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let store = LocalFsBlobStore::new(dir.path())?;
        let fx = seed_fixture(&store)?;
        let now = Utc
            .with_ymd_and_hms(2026, 12, 20, 12, 0, 0)
            .single()
            .ok_or("invalid timestamp")?;

        let dry_report = run_gc_blobs_with_conn(
            &fx.conn,
            &store,
            &GcBlobsOptions {
                grace_duration: Duration::days(7),
                dry_run: true,
                limit: 100,
                thumb_cache_dir: None,
            },
            now,
        )?;
        assert_eq!(dry_report.scanned, 2);
        assert_eq!(dry_report.purged, 0);
        assert_eq!(
            dry_report.reclaimed_bytes,
            fx.expired_1.byte_size + fx.expired_2.byte_size
        );
        assert!(store.exists(&StorageKey::parse(&fx.expired_1.storage_key)?)?);
        assert!(store.exists(&StorageKey::parse(&fx.expired_2.storage_key)?)?);
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test uses ? for setup and assertions for GC partial-failure safety"
    )]
    fn gc_blobs_partial_failure_only_marks_purged_on_success_and_converges_on_retry(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let store = LocalFsBlobStore::new(dir.path())?;
        let fx = seed_fixture(&store)?;
        let now = Utc
            .with_ymd_and_hms(2026, 12, 20, 12, 0, 0)
            .single()
            .ok_or("invalid timestamp")?;

        let failing_store = FailingOnKeyStore {
            inner: store.clone(),
            fail_key: fx.expired_1.storage_key.clone(),
        };
        let partial_report = run_gc_blobs_with_conn(
            &fx.conn,
            &failing_store,
            &GcBlobsOptions {
                grace_duration: Duration::days(7),
                dry_run: false,
                limit: 100,
                thumb_cache_dir: None,
            },
            now,
        )?;
        assert_eq!(partial_report.scanned, 2);
        assert_eq!(partial_report.purged, 1);
        assert_eq!(partial_report.failed, 1);
        assert!(ensure_no_failures(&partial_report).is_err());

        let purged_exp1: Option<String> = fx.conn.query_row(
            "SELECT purged_at FROM attachments WHERE id = 'att_exp1'",
            [],
            |r| r.get(0),
        )?;
        let purged_exp2: Option<String> = fx.conn.query_row(
            "SELECT purged_at FROM attachments WHERE id = 'att_exp2'",
            [],
            |r| r.get(0),
        )?;
        assert!(purged_exp1.is_none());
        assert!(purged_exp2.is_some());
        assert!(store.exists(&StorageKey::parse(&fx.expired_1.storage_key)?)?);
        assert!(!store.exists(&StorageKey::parse(&fx.expired_2.storage_key)?)?);

        let retry_report = run_gc_blobs_with_conn(
            &fx.conn,
            &store,
            &GcBlobsOptions {
                grace_duration: Duration::days(7),
                dry_run: false,
                limit: 1,
                thumb_cache_dir: None,
            },
            now,
        )?;
        assert_eq!(retry_report.scanned, 1);
        assert_eq!(retry_report.purged, 1);
        assert_eq!(retry_report.failed, 0);
        assert!(ensure_no_failures(&retry_report).is_ok());

        assert!(!store.exists(&StorageKey::parse(&fx.expired_1.storage_key)?)?);
        assert!(store.exists(&StorageKey::parse(&fx.active.storage_key)?)?);
        assert!(store.exists(&StorageKey::parse(&fx.recent_del.storage_key)?)?);
        Ok(())
    }
}
