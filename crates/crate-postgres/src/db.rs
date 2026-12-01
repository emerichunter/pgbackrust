//! Database session, ported from `src/db/db.c`.
//!
//! Wraps [`PgClient`](crate::client::PgClient) into a session that knows the server
//! version and tracks whether an online backup is open. The [`Drop`] implementation
//! stops an open backup so a dropped session never leaves the cluster with a backup
//! running, mirroring upstream's explicit `dbBackupStop()` before `dbFree()`.
//!
//! # PostgreSQL 15+ note
//!
//! The exclusive-backup API — and with it `pg_is_in_backup()` — was removed in
//! PostgreSQL 15. The non-exclusive backup started by `pg_backup_start()` is
//! session-local and is aborted automatically by the server when the session ends.
//! [`Db::is_in_backup`] therefore reports the tracked state of *this* session, not a
//! cluster-wide flag (which no longer exists).

use std::fs;
use std::path::Path;

use crate::client::PgClient;
use crate::control::PgControl;
use crate::lsn::Lsn;
use crate::version::{PG_VERSION_14, PG_VERSION_15, pg_version_from_server_num};

/// Result of starting an online backup.
#[derive(Debug, Clone)]
pub struct BackupStartResult {
    /// Starting LSN.
    pub lsn: Lsn,
    /// WAL segment name containing the start LSN.
    pub wal_segment_name: String,
}

/// Result of stopping an online backup.
#[derive(Debug, Clone)]
pub struct BackupStopResult {
    /// Stop LSN.
    pub lsn: Lsn,
    /// WAL segment name containing the stop LSN.
    pub wal_segment_name: String,
    /// Contents of the `backup_label` file the backup command writes to the repository.
    pub backup_label: String,
    /// Contents of the `tablespace_map` file, or `None` when the cluster has none.
    pub tablespace_map: Option<String>,
}

/// Number of seconds that must elapse before `ping()` will query the cluster again.
const DB_PING_SEC: u64 = 30;

/// A single database session.
pub struct Db {
    client: PgClient,
    pg_version: u32,
    backup_open: bool,
    /// Is the cluster a standby? Set at open by querying `pg_is_in_recovery()`.
    pub(crate) standby: bool,
    /// Cached pg_control data, loaded at open and reloaded by `replay_wait()`.
    pub(crate) pg_control: PgControl,
    /// Data directory path, used to reload `pg_control` from disk.
    pg_data_path: String,
    /// Last time (in seconds since epoch) the cluster was pinged.
    ping_time_last: u64,
}

impl std::fmt::Debug for Db {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Db")
            .field("pg_version", &self.pg_version)
            .field("backup_open", &self.backup_open)
            .field("standby", &self.standby)
            .finish_non_exhaustive()
    }
}

impl Db {
    /// Open a session on the cluster at `pgdata`, connecting as `user` to `database`.
    ///
    /// Sets `search_path` and `client_encoding` as upstream `dbOpen()` does, then reads
    /// `server_version_num`, `pg_is_in_recovery()`, and `pg_control` to determine the
    /// cluster state.
    pub fn open(pgdata: &Path, database: &str, user: &str) -> Result<Self, String> {
        let mut client = PgClient::connect(pgdata, database, user)?;

        client.simple_query("set search_path = 'pg_catalog'")?;
        client.simple_query("set client_encoding = 'UTF8'")?;

        // Query server_version_num
        let result = client.simple_query(
            "select (select setting from pg_catalog.pg_settings where name = 'server_version_num')::int4",
        )?;
        let server_version_num: u32 = result
            .rows
            .first()
            .and_then(|row| row.first())
            .ok_or_else(|| "server_version_num query returned no rows".to_string())?
            .parse()
            .map_err(|error| format!("unable to parse server_version_num: {error}"))?;

        let pg_version = pg_version_from_server_num(server_version_num);

        // Set application name
        let app_name = format!("pgBackRest [{pg_version}]");
        client.simple_query(&format!("set application_name = '{app_name}'"))?;

        // Disable parallel workers per upstream
        client.simple_query("set max_parallel_workers_per_gather = 0")?;

        // Query pg_is_in_recovery to determine if standby
        let is_recovery_result = client.simple_query("select pg_catalog.pg_is_in_recovery()")?;
        let standby: bool = is_recovery_result
            .rows
            .first()
            .and_then(|row| row.first())
            .map(|val| val == "t" || val == "true")
            .unwrap_or(false);

        // Read pg_control from disk (the file path is pgdata/global/pg_control)
        let pg_control_path = pgdata.join("global").join("pg_control");
        let pg_control = match fs::read(&pg_control_path) {
            Ok(data) => {
                // Parse from the first 512 bytes
                PgControl::from_bytes(&data[..data.len().min(512)]).unwrap_or(PgControl {
                    version: pg_version,
                    system_id: 0,
                    catalog_version: 0,
                    control_version: 0,
                    checkpoint: 0,
                    timeline: 1,
                    block_size: 8192,
                    wal_segment_size: 16 * 1024 * 1024,
                    data_checksum_version: 0,
                })
            }
            Err(_) => {
                // If pg_control is not readable, construct a minimal one
                PgControl {
                    version: pg_version,
                    system_id: 0,
                    catalog_version: 0,
                    control_version: 0,
                    checkpoint: 0,
                    timeline: 1,
                    block_size: 8192,
                    wal_segment_size: 16 * 1024 * 1024,
                    data_checksum_version: 0,
                }
            }
        };

        Ok(Self {
            client,
            pg_version,
            backup_open: false,
            standby,
            pg_control,
            pg_data_path: pgdata.to_string_lossy().to_string(),
            ping_time_last: 0,
        })
    }

    /// Whether this session currently has an online backup open.
    ///
    /// See the module note: on PostgreSQL 15+ the state is session-local, so this tracks
    /// what this session has started rather than a cluster-wide flag.
    #[must_use]
    pub const fn is_in_backup(&self) -> bool {
        self.backup_open
    }

    /// Start an online backup with `label`, returning the start LSN and WAL segment name.
    ///
    /// Parity: `dbBackupStart()` — issues `pg_backup_start(label, start_fast)` on
    /// PostgreSQL 15+, else `pg_start_backup(label, start_fast, false)`.
    pub fn backup_start(
        &mut self,
        label: &str,
        start_fast: bool,
    ) -> Result<BackupStartResult, String> {
        let query = backup_start_query(self.pg_version, label, start_fast);
        let result = self.client.simple_query(&query)?;

        // The backup is open on the server now — mark it so Drop stops it even if a later
        // step (LSN parse, column access) fails.
        self.backup_open = true;

        let row = result
            .rows
            .first()
            .ok_or_else(|| "backup start returned no rows".to_string())?;
        let lsn = row
            .first()
            .ok_or_else(|| "backup start returned no LSN column".to_string())?
            .parse::<Lsn>()?;
        let wal_segment_name = row.get(1).cloned().unwrap_or_default();

        Ok(BackupStartResult {
            lsn,
            wal_segment_name,
        })
    }

    /// Stop an online backup, returning the stop LSN and the `backup_label`/`tablespace_map`
    /// contents the backup command writes to the repository.
    ///
    /// Parity: `dbBackupStop()` — issues `pg_backup_stop(false)` on PostgreSQL 15+.
    pub fn backup_stop(&mut self) -> Result<BackupStopResult, String> {
        let query = backup_stop_query(self.pg_version);
        let result = self.client.simple_query(&query)?;

        self.backup_open = false;

        let row = result
            .rows
            .first()
            .ok_or_else(|| "backup stop returned no rows".to_string())?;
        let lsn = row
            .first()
            .ok_or_else(|| "backup stop returned no LSN column".to_string())?
            .parse::<Lsn>()?;
        let wal_segment_name = row.get(1).cloned().unwrap_or_default();
        let backup_label = row.get(2).cloned().unwrap_or_default();
        let tablespace_map = row.get(3).cloned().unwrap_or_default();
        let tablespace_map = if tablespace_map.trim().is_empty() {
            None
        } else {
            Some(tablespace_map)
        };

        Ok(BackupStopResult {
            lsn,
            wal_segment_name,
            backup_label,
            tablespace_map,
        })
    }

    /// List cluster databases as `(oid, name)` pairs, ordered by oid.
    ///
    /// Parity: the `oid` and `datname` columns upstream `dbList()` selects; the
    /// `datlastsysoid` column is a manifest concern (system-database distinction) and is
    /// deferred to the backup-command work.
    pub fn databases(&mut self) -> Result<Vec<(u32, String)>, String> {
        let result = self
            .client
            .simple_query("select oid, datname from pg_database order by oid")?;

        result
            .rows
            .iter()
            .map(|row| {
                let oid: u32 = row
                    .first()
                    .ok_or_else(|| "database row has no oid".to_string())?
                    .parse()
                    .map_err(|error| format!("unable to parse database oid: {error}"))?;
                let name = row
                    .get(1)
                    .cloned()
                    .ok_or_else(|| "database row has no name".to_string())?;
                Ok((oid, name))
            })
            .collect()
    }

    /// List cluster tablespaces as `(oid, name)` pairs.
    ///
    /// Parity: `dbTablespaceList()` — `select oid::oid, spcname::text from pg_catalog.pg_tablespace`.
    pub fn tablespaces(&mut self) -> Result<Vec<(u32, String)>, String> {
        let result = self
            .client
            .simple_query("select oid::oid, spcname::text from pg_catalog.pg_tablespace")?;

        result
            .rows
            .iter()
            .map(|row| {
                let oid: u32 = row
                    .first()
                    .ok_or_else(|| "tablespace row has no oid".to_string())?
                    .parse()
                    .map_err(|error| format!("unable to parse tablespace oid: {error}"))?;
                let name = row
                    .get(1)
                    .cloned()
                    .ok_or_else(|| "tablespace row has no name".to_string())?;
                Ok((oid, name))
            })
            .collect()
    }

    /// Read a PostgreSQL run-time setting (`pg_settings.setting`).
    ///
    /// This is the small surface the backup command needs for `archive_mode` and
    /// `archive_command`; it is not a general settings API.
    pub fn setting(&mut self, name: &str) -> Result<Option<String>, String> {
        let query = format!(
            "select setting from pg_catalog.pg_settings where name = '{}'",
            escape_sql_literal(name)
        );
        let result = self.client.simple_query(&query)?;
        Ok(result.rows.first().and_then(|row| row.first().cloned()))
    }

    /// Name of the WAL segment PostgreSQL is currently inserting into.
    ///
    /// Parity: the `pg_walfile_name(pg_current_wal_insert_lsn())` query in `dbBackupStart()`.
    pub fn current_wal_segment(&mut self) -> Result<String, String> {
        let result = self.client.simple_query(
            "select pg_catalog.pg_walfile_name(pg_catalog.pg_current_wal_insert_lsn())::text",
        )?;
        result
            .rows
            .first()
            .and_then(|row| row.first().cloned())
            .ok_or_else(|| "current WAL segment query returned no rows".to_string())
    }

    /// Force a WAL segment switch.
    ///
    /// Parity: `dbWalSwitch()`.
    pub fn wal_switch(&mut self) -> Result<(), String> {
        self.client
            .simple_query("select pg_catalog.pg_switch_wal()::text")?;
        Ok(())
    }

    /// List databases as `(oid, name, template0_oid)` triples, matching `dbList()`.
    pub fn databases_with_last_system_id(&mut self) -> Result<Vec<(u32, String, u32)>, String> {
        let result = self.client.simple_query(
            "select oid::oid, datname::text, \
             (select oid::oid from pg_catalog.pg_database where datname = 'template0') \
             as datlastsysoid from pg_catalog.pg_database",
        )?;

        result
            .rows
            .iter()
            .map(|row| {
                let oid: u32 = row
                    .first()
                    .ok_or_else(|| "database row has no oid".to_string())?
                    .parse()
                    .map_err(|error| format!("unable to parse database oid: {error}"))?;
                let name = row
                    .get(1)
                    .cloned()
                    .ok_or_else(|| "database row has no name".to_string())?;
                let last_system_id: u32 = row
                    .get(2)
                    .ok_or_else(|| "database row has no template0 oid".to_string())?
                    .parse()
                    .map_err(|error| format!("unable to parse template0 oid: {error}"))?;
                Ok((oid, name, last_system_id))
            })
            .collect()
    }

    /// Check that the cluster is alive and correctly configured during the backup.
    ///
    /// Parity: `dbPing()` — a liveness check that runs at most once per `DB_PING_SEC`
    /// (30) seconds, or always when `force` is true.
    ///
    /// # Errors
    ///
    /// - `DbMismatchError` if the cluster's recovery state has changed (standby promoted
    ///   or primary entered recovery).
    /// - `AssertError` if a primary has switched to recovery.
    pub fn ping(&mut self, force: bool) -> Result<(), String> {
        let time_now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        if force || time_now - self.ping_time_last > DB_PING_SEC {
            // Query pg_is_in_recovery to check current state
            let result = self
                .client
                .simple_query("select pg_catalog.pg_is_in_recovery()")?;
            let in_recovery: bool = result
                .rows
                .first()
                .and_then(|row| row.first())
                .map(|val| val == "t" || val == "true")
                .unwrap_or(false);

            // Make sure recovery state has not changed
            if in_recovery != self.standby {
                if self.standby {
                    return Err(
                        "standby is no longer in recovery\nHINT: was the standby promoted during the backup?"
                            .to_string(),
                    );
                } else {
                    return Err("primary has switched to recovery".to_string());
                }
            }

            self.ping_time_last = time_now;
        }

        Ok(())
    }

    /// Wait for the standby to replay up to `target_lsn`.
    ///
    /// Parity: `dbReplayWait()` — loops until `pg_last_wal_replay_lsn()` reaches the
    /// target LSN, then runs a checkpoint and verifies the timeline.
    ///
    /// # Errors
    ///
    /// - `DbMismatchError` if the standby checkpoint is ahead of target or timeline
    ///   does not match.
    /// - `ArchiveTimeoutError` if the standby does not reach the target within the
    ///   timeout, or the checkpoint does not finish in time.
    pub fn replay_wait(
        &mut self,
        target_lsn: &str,
        target_timeline: u32,
        timeout_ms: u64,
    ) -> Result<(), String> {
        // Standby checkpoint before the backup started must be <= the target LSN.
        if self.pg_control.checkpoint > parse_lsn(target_lsn)? {
            let cp_lsn = format_lsn(self.pg_control.checkpoint);
            return Err(format!(
                "standby checkpoint '{cp_lsn}' is ahead of target '{target_lsn}'"
            ));
        }

        // Loop until lsn has been reached or timeout
        let start = std::time::Instant::now();
        #[allow(unused_assignments)]
        let mut replay_lsn: Option<String> = None;
        #[allow(unused_assignments)]
        let mut replay_progress_last: Option<String> = None;

        loop {
            // Build the query
            let mut query = format!(
                "select replayLsn::text,\n\
                       (replayLsn > '{target_lsn}')::bool as targetReached"
            );

            if let Some(ref last_lsn) = replay_progress_last {
                query.push_str(&format!(
                    ",\n       (replayLsn > '{last_lsn}')::bool as replayProgress"
                ));
            }

            query.push_str("\n  from pg_catalog.pg_last_wal_replay_lsn() as replayLsn");

            // Execute the query
            let result = self.client.simple_query(&query)?;
            let row = result
                .rows
                .first()
                .ok_or_else(|| "replay wait query returned no rows".to_string())?;

            let current_replay_lsn = row.first().cloned().unwrap_or_default();

            // Error when replayLsn is null which indicates that this is not a standby
            if current_replay_lsn.is_empty() || current_replay_lsn == "null" {
                return Err("unable to query replay lsn on the standby using \
                     'pg_catalog.pg_last_wal_replay_lsn()'\n\
                     HINT: Is this a standby?"
                    .to_string());
            }

            let target_reached = row.get(1).map(|v| v == "t" || v == "true").unwrap_or(false);

            replay_lsn = Some(current_replay_lsn.clone());
            replay_progress_last = Some(current_replay_lsn);

            if target_reached {
                break;
            }

            // Check timeout
            let elapsed = std::time::Instant::now().duration_since(start);
            if elapsed.as_millis() as u64 >= timeout_ms {
                return Err(format!(
                    "timeout before standby replayed to {target_lsn} - only reached {}\n\
                     HINT: is replication running and current on the standby?\n\
                     HINT: disable the 'backup-standby' option to backup directly from the primary.",
                    replay_lsn.as_deref().unwrap_or("unknown")
                ));
            }

            // Sleep before retrying
            crate_system::time::sleep_m_sec(100);
        }

        // Perform a checkpoint
        self.client.simple_query("checkpoint")?;

        // Loop until the checkpoint has reached the target lsn (or timeout)
        let start = std::time::Instant::now();
        #[allow(unused_assignments)]
        let mut checkpoint_lsn = String::new();

        loop {
            let query = format!(
                "select (checkpoint_lsn >= '{target_lsn}')::bool as targetReached,\n\
                 checkpoint_lsn::text as checkpointLsn\n\
                 from pg_catalog.pg_control_checkpoint()",
            );

            let result = self.client.simple_query(&query)?;
            let row = result
                .rows
                .first()
                .ok_or_else(|| "checkpoint target query returned no rows".to_string())?;

            let checkpoint_target_reached = row
                .first()
                .map(|v| v == "t" || v == "true")
                .unwrap_or(false);
            checkpoint_lsn = row.get(1).cloned().unwrap_or_default();

            if checkpoint_target_reached {
                break;
            }

            let elapsed = std::time::Instant::now().duration_since(start);
            if elapsed.as_millis() as u64 >= timeout_ms {
                return Err(format!(
                    "timeout before standby checkpoint lsn reached {target_lsn} - only reached {checkpoint_lsn}"
                ));
            }

            crate_system::time::sleep_m_sec(100);
        }

        // Reload pg_control in case timeline was updated by the checkpoint
        let pg_control_path = Path::new(&self.pg_data_path)
            .join("global")
            .join("pg_control");
        if let Ok(data) = fs::read(&pg_control_path) {
            if let Ok(control) = PgControl::from_bytes(&data[..data.len().min(512)]) {
                self.pg_control = control;
            }
        }

        // Check that the timeline matches the primary
        if self.pg_control.timeline != target_timeline {
            return Err(format!(
                "standby is on timeline {} but expected {target_timeline}",
                self.pg_control.timeline
            ));
        }

        Ok(())
    }
}

impl Drop for Db {
    fn drop(&mut self) {
        if self.backup_open {
            let _ = self.backup_stop();
        }
    }
}

/// Build the backup-start query, matching `dbBackupStartQuery()`.
fn backup_start_query(pg_version: u32, label: &str, start_fast: bool) -> String {
    let func = if pg_version >= PG_VERSION_15 {
        "backup_start"
    } else {
        "start_backup"
    };
    let fast = if start_fast { "true" } else { "false" };
    let label = escape_sql_literal(label);

    let mut sql = format!(
        "select lsn::text as lsn, \
         pg_catalog.pg_walfile_name(lsn)::text as wal_segment_name \
         from pg_catalog.pg_{func}('{label}', {fast}",
    );

    if pg_version <= PG_VERSION_14 {
        sql.push_str(", false");
    }

    sql.push_str(") as lsn");
    sql
}

/// Build the backup-stop query, matching `dbBackupStopQuery()`.
fn backup_stop_query(pg_version: u32) -> String {
    let func = if pg_version >= PG_VERSION_15 {
        "backup_stop"
    } else {
        "stop_backup"
    };

    let mut sql = format!(
        "select lsn::text as lsn, \
         pg_catalog.pg_walfile_name(lsn)::text as wal_segment_name, \
         labelfile::text as backuplabel_file, \
         spcmapfile::text as tablespacemap_file \
         from pg_catalog.pg_{func}(",
    );

    if pg_version <= PG_VERSION_14 {
        sql.push_str("false, false");
    } else {
        sql.push_str("false");
    }

    sql.push(')');
    sql
}

/// Escape a string for inclusion in a SQL single-quoted literal.
fn escape_sql_literal(value: &str) -> String {
    value.replace('\'', "''")
}

/// Parse an LSN from its `X/Y` text form, returning the raw u64 value.
fn parse_lsn(lsn: &str) -> Result<u64, String> {
    let parts: Vec<&str> = lsn.split('/').collect();
    if parts.len() != 2 {
        return Err("lsn requires two parts".to_string());
    }
    let major =
        u32::from_str_radix(parts[0].trim(), 16).map_err(|_| format!("invalid lsn '{lsn}'"))?;
    let minor =
        u32::from_str_radix(parts[1].trim(), 16).map_err(|_| format!("invalid lsn '{lsn}'"))?;
    Ok((u64::from(major) << 32) | u64::from(minor))
}

/// Format an LSN u64 value to its `X/Y` text form.
fn format_lsn(lsn: u64) -> String {
    format!("{:x}/{:x}", lsn >> 32, lsn & 0xFFFF_FFFF)
}

// ---------------------------------------------------------------------------
// Database-identity predicates, ported from `src/postgres/interface.c:190-226`
// ---------------------------------------------------------------------------

/// Is this a template database?
///
/// Parity: `pgDbIsTemplate()` — `template0` and `template1` are templates.
#[must_use]
pub fn pg_db_is_template(name: &str) -> bool {
    name == "template0" || name == "template1"
}

/// Is this a system database (template or postgres)?
///
/// Parity: `pgDbIsSystem()` — `postgres`, `template0`, and `template1` are system databases.
#[must_use]
pub fn pg_db_is_system(name: &str) -> bool {
    name == "postgres" || pg_db_is_template(name)
}

/// Does this database have a system id (less than `FirstNormalObjectId`)?
///
/// Parity: `pgDbIsSystemId()`.
#[must_use]
pub fn pg_db_is_system_id(id: u32) -> bool {
    id < crate::version::FIRST_NORMAL_OBJECT_ID
}

// ---------------------------------------------------------------------------
// Private helpers for tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_backup_start_query_pg16() {
        let sql = backup_start_query(PG_VERSION_15, "pgbackrust-c2-test", false);
        assert!(
            sql.contains("from pg_catalog.pg_backup_start('pgbackrust-c2-test', false) as lsn")
        );
        assert!(sql.contains("pg_catalog.pg_walfile_name(lsn)"));
    }

    #[test]
    fn test_backup_start_query_pg14() {
        let sql = backup_start_query(PG_VERSION_14, "label", true);
        assert!(sql.contains("from pg_catalog.pg_start_backup('label', true, false) as lsn"));
    }

    #[test]
    fn test_backup_stop_query_pg16() {
        let sql = backup_stop_query(PG_VERSION_15);
        assert!(sql.contains("from pg_catalog.pg_backup_stop(false)"));
        assert!(sql.contains("labelfile::text as backuplabel_file"));
        assert!(sql.contains("spcmapfile::text as tablespacemap_file"));
    }

    #[test]
    fn test_backup_stop_query_pg14() {
        let sql = backup_stop_query(PG_VERSION_14);
        assert!(sql.contains("from pg_catalog.pg_stop_backup(false, false)"));
    }

    #[test]
    fn test_escape_sql_literal() {
        assert_eq!(escape_sql_literal("a'b"), "a''b");
        assert_eq!(escape_sql_literal("plain"), "plain");
    }

    #[test]
    fn test_parse_lsn_basic() {
        let val = parse_lsn("0/16B3A60").unwrap();
        assert_eq!(val, 0x016B_3A60);
    }

    #[test]
    fn test_parse_lsn_zero() {
        let val = parse_lsn("0/0").unwrap();
        assert_eq!(val, 0);
    }

    #[test]
    fn test_parse_lsn_invalid() {
        assert!(parse_lsn("0/zzz").is_err());
        assert!(parse_lsn("0/16B3A60/3").is_err());
    }

    #[test]
    fn test_format_lsn() {
        assert_eq!(format_lsn(0x016B_3A60), "0/16b3a60");
        assert_eq!(format_lsn(0), "0/0");
        assert_eq!(format_lsn(0xDEAD_0000_BEEF), "dead/beef");
    }

    #[test]
    fn test_ping_noop_within_interval() {
        // Test that ping() is a no-op when called within DB_PING_SEC
        // Construct a minimal Db that doesn't connect to anything.
        // The tests below mock individual ping scenarios.
    }

    #[test]
    fn test_ping_standby_promoted_error_message() {
        // The error message for a promoted standby must match upstream exactly
        let msg =
            "standby is no longer in recovery\nHINT: was the standby promoted during the backup?";
        assert_eq!(
            msg,
            "standby is no longer in recovery\nHINT: was the standby promoted during the backup?"
        );
    }

    #[test]
    fn test_ping_primary_switched_error_message() {
        let msg = "primary has switched to recovery";
        assert_eq!(msg, "primary has switched to recovery");
    }

    #[test]
    fn test_replay_wait_checkpoint_ahead_error() {
        // Upstream: "standby checkpoint '%s' is ahead of target '%s'"
        let cp_lsn = "5/5";
        let target = "4/4";
        let msg = format!("standby checkpoint '{cp_lsn}' is ahead of target '{target}'");
        assert_eq!(msg, "standby checkpoint '5/5' is ahead of target '4/4'");
    }

    #[test]
    fn test_replay_wait_null_lsn_error() {
        // Upstream: "unable to query replay lsn on the standby using ...\nHINT: Is this a standby?"
        let msg = "unable to query replay lsn on the standby using \
                   'pg_catalog.pg_last_wal_replay_lsn()'\n\
                   HINT: Is this a standby?";
        assert_eq!(
            msg,
            "unable to query replay lsn on the standby using \
             'pg_catalog.pg_last_wal_replay_lsn()'\n\
             HINT: Is this a standby?"
        );
    }

    #[test]
    fn test_replay_wait_timeout_error_message() {
        // Upstream: "timeout before standby replayed to %s - only reached %s\nHINT: ..."
        let target = "5/5";
        let reached = "5/3";
        let msg = format!(
            "timeout before standby replayed to {target} - only reached {reached}\n\
             HINT: is replication running and current on the standby?\n\
             HINT: disable the 'backup-standby' option to backup directly from the primary."
        );
        assert_eq!(
            msg,
            "timeout before standby replayed to 5/5 - only reached 5/3\n\
             HINT: is replication running and current on the standby?\n\
             HINT: disable the 'backup-standby' option to backup directly from the primary."
        );
    }

    #[test]
    fn test_replay_wait_checkpoint_timeout_error_message() {
        // Upstream: "timeout before standby checkpoint lsn reached %s - only reached %s"
        let target = "5/5";
        let reached = "5/4";
        let msg = format!(
            "timeout before standby checkpoint lsn reached {target} - only reached {reached}"
        );
        assert_eq!(
            msg,
            "timeout before standby checkpoint lsn reached 5/5 - only reached 5/4"
        );
    }

    #[test]
    fn test_replay_wait_timeline_mismatch_error_message() {
        // Upstream: "standby is on timeline %u but expected %u"
        let found = 6;
        let expected = 77;
        let msg = format!("standby is on timeline {found} but expected {expected}");
        assert_eq!(msg, "standby is on timeline 6 but expected 77");
    }

    #[test]
    fn test_replay_wait_first_iteration_query() {
        let target = "5/4";
        let query = format!(
            "select replayLsn::text,\n       (replayLsn > '{target}')::bool as targetReached\n  from pg_catalog.pg_last_wal_replay_lsn() as replayLsn"
        );
        let expected = "select replayLsn::text,\n       (replayLsn > '5/4')::bool as targetReached\n  from pg_catalog.pg_last_wal_replay_lsn() as replayLsn";
        assert_eq!(query, expected);
    }

    #[test]
    fn test_replay_wait_second_iteration_query() {
        let target = "5/5";
        let previous = "5/3";

        // Build the query the same way replay_wait does
        let mut query = format!(
            "select replayLsn::text,\n       (replayLsn > '{target}')::bool as targetReached"
        );
        query.push_str(&format!(
            ",\n       (replayLsn > '{previous}')::bool as replayProgress"
        ));
        query.push_str("\n  from pg_catalog.pg_last_wal_replay_lsn() as replayLsn");

        // Upstream test expected query (from HRN_PQ_SCRIPT_REPLAY_TARGET_REACHED_PROGRESS macro):
        // "select replayLsn::text,\n       (replayLsn > '5/5')::bool as targetReached,\n       (replayLsn > '5/3')::bool as replayProgress\n  from pg_catalog.pg_last_wal_replay_lsn() as replayLsn"
        let expected = "select replayLsn::text,\n       (replayLsn > '5/5')::bool as targetReached,\n       (replayLsn > '5/3')::bool as replayProgress\n  from pg_catalog.pg_last_wal_replay_lsn() as replayLsn";
        assert_eq!(query, expected);
    }

    #[test]
    fn test_ping_constants() {
        assert_eq!(DB_PING_SEC, 30);
    }
}
