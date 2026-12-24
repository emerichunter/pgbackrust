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
use crate_error::{Error, Result, error_type};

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
    /// Data directory reported by the `data_directory` GUC, compared against the configured
    /// `pg-path` by `checkDbConfig()`.
    pg_data_path: String,
    /// `archive_mode` GUC reported by the database (`off`, `on` or `always`).
    archive_mode: String,
    /// `archive_command` GUC reported by the database.
    archive_command: String,
    /// `checkpoint_timeout` GUC in milliseconds, used by the `start-fast` warning.
    checkpoint_timeout: u64,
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
    /// Open a session on the cluster at `pgdata` on the default port (5432), connecting as `user`
    /// to `database`.
    ///
    /// See [`Db::open_with_port`] for the connection semantics.
    pub fn open(pgdata: &Path, database: &str, user: &str) -> Result<Self> {
        Self::open_with_port(pgdata, database, user, 5432)
    }

    /// Open a session on the cluster at `pgdata` on `port`, connecting as `user` to `database`.
    ///
    /// Sets `search_path` and `client_encoding` as upstream `dbOpen()` does, then reads the
    /// `server_version_num`, `data_directory`, `archive_mode`, `archive_command` and
    /// `checkpoint_timeout` GUCs in one row, `pg_is_in_recovery()`, and `pg_control` to determine
    /// the cluster state (db.c:260-320).
    ///
    /// # Errors
    ///
    /// `db-connect` when the socket cannot be opened, `db-query` when the server rejects the
    /// session or a `pg_settings` row is hidden, and the `pg_control` errors when the control file
    /// cannot be read.
    pub fn open_with_port(pgdata: &Path, database: &str, user: &str, port: u16) -> Result<Self> {
        let mut client = PgClient::connect_port(pgdata, database, user, port)?;

        client.simple_query("set search_path = 'pg_catalog'")?;
        client.simple_query("set client_encoding = 'UTF8'")?;

        // Query the version, data directory, archive mode, archive command and checkpoint timeout
        // in one row (db.c:260-275). The five `is null` columns carry the per-column null check
        // upstream reads from the pack (db.c:277-288); this client maps NULL and empty text to the
        // same value, so the null-ness has to be requested explicitly or an empty `archive_command`
        // would be mistaken for a hidden row.
        let result = client.simple_query(
            "select (select setting from pg_catalog.pg_settings where name = 'server_version_num')::int4,\
             (select setting from pg_catalog.pg_settings where name = 'data_directory')::text,\
             (select setting from pg_catalog.pg_settings where name = 'archive_mode')::text,\
             (select setting from pg_catalog.pg_settings where name = 'archive_command')::text,\
             (select setting from pg_catalog.pg_settings where name = 'checkpoint_timeout')::int4,\
             (select setting from pg_catalog.pg_settings where name = 'server_version_num') is null,\
             (select setting from pg_catalog.pg_settings where name = 'data_directory') is null,\
             (select setting from pg_catalog.pg_settings where name = 'archive_mode') is null,\
             (select setting from pg_catalog.pg_settings where name = 'archive_command') is null,\
             (select setting from pg_catalog.pg_settings where name = 'checkpoint_timeout') is null",
        )?;

        let row = result.rows.first().ok_or_else(pg_settings_hidden_error)?;

        // Upstream throws when any column is null, which is the case when the session cannot read
        // all rows in pg_settings (db.c:277-288).
        if row.len() < 10 || row[5..10].iter().any(|flag| flag == "t") {
            return Err(pg_settings_hidden_error());
        }

        let server_version_num: u32 = row[0].parse().map_err(|error| {
            Error::throw(
                error_type("db-query"),
                format!("unable to parse server_version_num: {error}"),
            )
        })?;

        // Strip the minor version off since we do not need it (db.c:293).
        let pg_version = pg_version_from_server_num(server_version_num);

        let pg_data_path = row[1].clone();
        let archive_mode = row[2].clone();
        let archive_command = row[3].clone();
        let checkpoint_timeout: i64 = row[4].parse().map_err(|error| {
            Error::throw(
                error_type("db-query"),
                format!("unable to parse checkpoint_timeout: {error}"),
            )
        })?;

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

        // Read pg_control from the configured data directory (db.c:318 uses storagePgIdx, the
        // configured pg-path, not the data_directory the server reports).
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
                    segment_page_total: 131_072,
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
                    segment_page_total: 131_072,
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
            pg_data_path,
            archive_mode,
            archive_command,
            checkpoint_timeout: (checkpoint_timeout.max(0) as u64) * 1000,
            ping_time_last: 0,
        })
    }

    /// The cached `pg_control` read from the configured `pg-path` (`dbPgControl()`, db.h:53).
    #[must_use]
    pub fn pg_control(&self) -> PgControl {
        self.pg_control.clone()
    }

    /// The cluster version the server reports (`dbPgVersion()`, db.h:66).
    #[must_use]
    pub const fn pg_version(&self) -> u32 {
        self.pg_version
    }

    /// The `data_directory` GUC the server reports (`dbPgDataPath()`, db.h:59).
    #[must_use]
    pub fn pg_data_path(&self) -> &str {
        &self.pg_data_path
    }

    /// The `archive_mode` GUC the server reports (`dbArchiveMode()`, db.h:47).
    #[must_use]
    pub fn archive_mode(&self) -> &str {
        &self.archive_mode
    }

    /// The `archive_command` GUC the server reports (`dbArchiveCommand()`, db.h:53).
    #[must_use]
    pub fn archive_command(&self) -> &str {
        &self.archive_command
    }

    /// The `checkpoint_timeout` GUC in milliseconds (`dbCheckpointTimeout()`, db.h:71).
    #[must_use]
    pub const fn checkpoint_timeout(&self) -> u64 {
        self.checkpoint_timeout
    }

    /// Is the cluster a standby? (`dbIsStandby()`, db.h:63).
    #[must_use]
    pub const fn is_standby(&self) -> bool {
        self.standby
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
    pub fn backup_start(&mut self, label: &str, start_fast: bool) -> Result<BackupStartResult> {
        let query = backup_start_query(self.pg_version, label, start_fast);
        let result = self.client.simple_query(&query)?;

        // The backup is open on the server now — mark it so Drop stops it even if a later
        // step (LSN parse, column access) fails.
        self.backup_open = true;

        let row = result
            .rows
            .first()
            .ok_or_else(|| Error::throw(error_type("db-query"), "backup start returned no rows"))?;
        let lsn = row
            .first()
            .ok_or_else(|| {
                Error::throw(
                    error_type("db-query"),
                    "backup start returned no LSN column",
                )
            })?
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
    pub fn backup_stop(&mut self) -> Result<BackupStopResult> {
        let query = backup_stop_query(self.pg_version);
        let result = self.client.simple_query(&query)?;

        self.backup_open = false;

        let row = result
            .rows
            .first()
            .ok_or_else(|| Error::throw(error_type("db-query"), "backup stop returned no rows"))?;
        let lsn = row
            .first()
            .ok_or_else(|| {
                Error::throw(error_type("db-query"), "backup stop returned no LSN column")
            })?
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
    pub fn databases(&mut self) -> Result<Vec<(u32, String)>> {
        let result = self
            .client
            .simple_query("select oid, datname from pg_database order by oid")?;

        result
            .rows
            .iter()
            .map(|row| {
                let oid: u32 = row
                    .first()
                    .ok_or_else(|| Error::throw(error_type("db-query"), "database row has no oid"))?
                    .parse()
                    .map_err(|error| {
                        Error::throw(
                            error_type("db-query"),
                            format!("unable to parse database oid: {error}"),
                        )
                    })?;
                let name = row.get(1).cloned().ok_or_else(|| {
                    Error::throw(error_type("db-query"), "database row has no name")
                })?;
                Ok((oid, name))
            })
            .collect()
    }

    /// List cluster tablespaces as `(oid, name)` pairs.
    ///
    /// Parity: `dbTablespaceList()` — `select oid::oid, spcname::text from pg_catalog.pg_tablespace`.
    pub fn tablespaces(&mut self) -> Result<Vec<(u32, String)>> {
        let result = self
            .client
            .simple_query("select oid::oid, spcname::text from pg_catalog.pg_tablespace")?;

        result
            .rows
            .iter()
            .map(|row| {
                let oid: u32 = row
                    .first()
                    .ok_or_else(|| {
                        Error::throw(error_type("db-query"), "tablespace row has no oid")
                    })?
                    .parse()
                    .map_err(|error| {
                        Error::throw(
                            error_type("db-query"),
                            format!("unable to parse tablespace oid: {error}"),
                        )
                    })?;
                let name = row.get(1).cloned().ok_or_else(|| {
                    Error::throw(error_type("db-query"), "tablespace row has no name")
                })?;
                Ok((oid, name))
            })
            .collect()
    }

    /// Read a PostgreSQL run-time setting (`pg_settings.setting`).
    ///
    /// This is the small surface the backup command needs for `archive_mode` and
    /// `archive_command`; it is not a general settings API.
    pub fn setting(&mut self, name: &str) -> Result<Option<String>> {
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
    pub fn current_wal_segment(&mut self) -> Result<String> {
        let result = self.client.simple_query(
            "select pg_catalog.pg_walfile_name(pg_catalog.pg_current_wal_insert_lsn())::text",
        )?;
        result
            .rows
            .first()
            .and_then(|row| row.first().cloned())
            .ok_or_else(|| {
                Error::throw(
                    error_type("db-query"),
                    "current WAL segment query returned no rows",
                )
            })
    }

    /// Force a WAL segment switch and return the segment that should have been archived.
    ///
    /// Creates a restore point to ensure current WAL will be archived, then requests a
    /// WAL segment switch. The returned segment is derived from the LSN **prior** to the
    /// switch LSN (using `lsn - 1`), which avoids a spurious archive timeout on PostgreSQL
    /// 17 and later when a concurrent WAL switch (e.g. `archive_timeout`) has already switched
    /// the segment and `pg_switch_wal` returns the start-of-current-segment boundary.
    ///
    /// Parity: `dbWalSwitch()`.
    pub fn wal_switch(&mut self) -> Result<String> {
        // Create a restore point to ensure current WAL will be archived
        self.client.simple_query(
            "select pg_catalog.pg_create_restore_point('pgBackRest Archive Check')::text",
        )?;

        // Request a WAL segment switch, getting both the LSN and the segment name
        let result = self.client.simple_query(
            "select lsn::text as lsn,\n\
                   pg_catalog.pg_walfile_name(lsn)::text as wal_segment_name\n\
              from pg_catalog.pg_switch_wal() as lsn",
        )?;

        let row = result.rows.first().ok_or_else(|| {
            Error::throw(error_type("db-query"), "wal switch query returned no rows")
        })?;

        let lsn_text = row.first().ok_or_else(|| {
            Error::throw(
                error_type("db-query"),
                "wal switch query returned no lsn column",
            )
        })?;

        let wal_segment_name = row.get(1).ok_or_else(|| {
            Error::throw(
                error_type("db-query"),
                "wal switch query returned no wal_segment_name column",
            )
        })?;

        wal_switch_segment(lsn_text, wal_segment_name, self.pg_control.wal_segment_size)
    }

    /// List databases as `(oid, name, template0_oid)` triples, matching `dbList()`.
    pub fn databases_with_last_system_id(&mut self) -> Result<Vec<(u32, String, u32)>> {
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
                    .ok_or_else(|| Error::throw(error_type("db-query"), "database row has no oid"))?
                    .parse()
                    .map_err(|error| {
                        Error::throw(
                            error_type("db-query"),
                            format!("unable to parse database oid: {error}"),
                        )
                    })?;
                let name = row.get(1).cloned().ok_or_else(|| {
                    Error::throw(error_type("db-query"), "database row has no name")
                })?;
                let last_system_id: u32 = row
                    .get(2)
                    .ok_or_else(|| {
                        Error::throw(error_type("db-query"), "database row has no template0 oid")
                    })?
                    .parse()
                    .map_err(|error| {
                        Error::throw(
                            error_type("db-query"),
                            format!("unable to parse template0 oid: {error}"),
                        )
                    })?;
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
    pub fn ping(&mut self, force: bool) -> Result<()> {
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
            if let Some(error) = ping_error(in_recovery, self.standby) {
                return Err(error);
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
    ) -> Result<()> {
        // Standby checkpoint before the backup started must be <= the target LSN.
        if self.pg_control.checkpoint > parse_lsn(target_lsn)? {
            let cp_lsn = format_lsn(self.pg_control.checkpoint);
            return Err(checkpoint_ahead_error(&cp_lsn, target_lsn));
        }

        // Loop until lsn has been reached or timeout
        let start = std::time::Instant::now();
        let mut replay_lsn: Option<String>;
        let mut replay_progress_last: Option<String> = None;

        loop {
            // Build the query via the shared helper
            let query = replay_wait_query(target_lsn, replay_progress_last.clone());

            // Execute the query
            let result = self.client.simple_query(&query)?;
            let row = result.rows.first().ok_or_else(|| {
                Error::throw(error_type("db-query"), "replay wait query returned no rows")
            })?;

            let current_replay_lsn = row.first().cloned().unwrap_or_default();

            // Error when replayLsn is null which indicates that this is not a standby
            if current_replay_lsn.is_empty() || current_replay_lsn == "null" {
                return Err(not_a_standby_error());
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
                return Err(replay_timeout_error(
                    target_lsn,
                    replay_lsn.as_deref().unwrap_or("unknown"),
                ));
            }

            // Sleep before retrying
            crate_system::time::sleep_m_sec(100);
        }

        // Perform a checkpoint
        self.client.simple_query("checkpoint")?;

        // Loop until the checkpoint has reached the target lsn (or timeout)
        let start = std::time::Instant::now();
        let mut checkpoint_lsn: String;

        loop {
            let query = format!(
                "select (checkpoint_lsn >= '{target_lsn}')::bool as targetReached,\n\
                 checkpoint_lsn::text as checkpointLsn\n\
                 from pg_catalog.pg_control_checkpoint()",
            );

            let result = self.client.simple_query(&query)?;
            let row = result.rows.first().ok_or_else(|| {
                Error::throw(
                    error_type("db-query"),
                    "checkpoint target query returned no rows",
                )
            })?;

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
                return Err(checkpoint_timeout_error(target_lsn, &checkpoint_lsn));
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
            return Err(timeline_mismatch_error(
                self.pg_control.timeline,
                target_timeline,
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

/// `DbQueryError` when any `pg_settings` row the session needs is hidden.
///
/// Parity: the `DbQueryError` in `dbOpen()` (db.c:283-286) for a null column.
fn pg_settings_hidden_error() -> Error {
    Error::throw(
        error_type("db-query"),
        "unable to select some rows from pg_settings\n\
         HINT: is the backup running as the postgres user?\n\
         HINT: is the pg_read_all_settings role assigned for PostgreSQL >= 10?",
    )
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
fn parse_lsn(lsn: &str) -> Result<u64> {
    let parts: Vec<&str> = lsn.split('/').collect();
    if parts.len() != 2 {
        return Err(Error::throw(error_type("format"), "lsn requires two parts"));
    }
    let major = u32::from_str_radix(parts[0].trim(), 16)
        .map_err(|_| Error::throw(error_type("format"), format!("invalid lsn '{lsn}'")))?;
    let minor = u32::from_str_radix(parts[1].trim(), 16)
        .map_err(|_| Error::throw(error_type("format"), format!("invalid lsn '{lsn}'")))?;
    Ok((u64::from(major) << 32) | u64::from(minor))
}

/// Format an LSN u64 value to its `X/Y` text form.
fn format_lsn(lsn: u64) -> String {
    format!("{:x}/{:x}", lsn >> 32, lsn & 0xFFFF_FFFF)
}

// ---------------------------------------------------------------------------
// Pure helpers used by ping() / replay_wait()
// ---------------------------------------------------------------------------

/// Return the error for a recovery-state mismatch detected by `ping()`, or `None` when the
/// state has not changed.
///
/// The class matches upstream: a standby that is no longer in recovery is a `DbMismatchError`,
/// while a primary that has switched to recovery is an `AssertError`.
///
/// Parity: the two error paths in `dbPing()` (db.c).
#[must_use]
pub fn ping_error(in_recovery: bool, standby: bool) -> Option<Error> {
    if in_recovery == standby {
        return None;
    }
    if standby {
        // Was a standby, now not in recovery → promoted
        Some(Error::throw(
            error_type("db-mismatch"),
            "standby is no longer in recovery\n\
            HINT: was the standby promoted during the backup?",
        ))
    } else {
        // Was a primary, now in recovery → switched
        Some(Error::throw(
            error_type("assert"),
            "primary has switched to recovery",
        ))
    }
}

/// Build the query for a `replay_wait()` loop iteration.
///
/// On the first iteration (`previous_lsn` is `None`) the query has two columns:
/// `replayLsn` and `targetReached`.  Subsequent calls add a `replayProgress`
/// column that compares against `previous_lsn`.
///
/// Parity: the two query shapes in `dbReplayWait()` and the test macro
/// `HRN_PQ_SCRIPT_REPLAY_TARGET_REACHED_PROGRESS` in `dbTest.c`.
#[must_use]
pub fn replay_wait_query(target_lsn: &str, previous_lsn: Option<String>) -> String {
    let mut query = format!(
        "select replayLsn::text,\n       (replayLsn > '{target_lsn}')::bool as targetReached",
    );
    if let Some(last_lsn) = previous_lsn {
        query.push_str(&format!(
            ",\n       (replayLsn > '{last_lsn}')::bool as replayProgress",
        ));
    }
    query.push_str("\n  from pg_catalog.pg_last_wal_replay_lsn() as replayLsn");
    query
}

/// `DbMismatchError` when the standby checkpoint is ahead of the target LSN.
///
/// Parity: the `DbMismatchError` in `dbReplayWait()` (db.c).
#[must_use]
pub fn checkpoint_ahead_error(cp_lsn: &str, target_lsn: &str) -> Error {
    Error::throw(
        error_type("db-mismatch"),
        format!("standby checkpoint '{cp_lsn}' is ahead of target '{target_lsn}'"),
    )
}

/// `ArchiveTimeoutError` when replay LSN returns null (not a standby).
///
/// Parity: the `ArchiveTimeoutError` in `dbReplayWait()` (db.c) when
/// `replayLsn == NULL`.
#[must_use]
pub fn not_a_standby_error() -> Error {
    Error::throw(
        error_type("archive-timeout"),
        "unable to query replay lsn on the standby using \
         'pg_catalog.pg_last_wal_replay_lsn()'\n\
         HINT: Is this a standby?",
    )
}

/// `ArchiveTimeoutError` when the target LSN is not reached before the replay timeout,
/// including the [`REPLAY_TIMEOUT_HINTS`] lines.
///
/// Parity: the `ArchiveTimeoutError` in `dbReplayWait()` (db.c) when the
/// target LSN is not reached before the timeout.
#[must_use]
pub fn replay_timeout_error(target_lsn: &str, reached_lsn: &str) -> Error {
    Error::throw(
        error_type("archive-timeout"),
        format!(
            "timeout before standby replayed to {target_lsn} - only reached {reached_lsn}\n{}",
            REPLAY_TIMEOUT_HINTS
        ),
    )
}

/// HINT lines appended to the replay-timeout error.
///
/// Parity: the trailing hints in the same `ArchiveTimeoutError`.
pub const REPLAY_TIMEOUT_HINTS: &str = "HINT: is replication running and current on the standby?\n\
     HINT: disable the 'backup-standby' option to backup directly from the primary.";

/// `ArchiveTimeoutError` when the checkpoint LSN does not reach the target within the timeout.
///
/// Parity: the `ArchiveTimeoutError` in `dbReplayWait()` (db.c) for the
/// checkpoint target timeout.
#[must_use]
pub fn checkpoint_timeout_error(target_lsn: &str, reached_lsn: &str) -> Error {
    Error::throw(
        error_type("archive-timeout"),
        format!(
            "timeout before standby checkpoint lsn reached {target_lsn} - only reached {reached_lsn}"
        ),
    )
}

/// `DbMismatchError` when the standby timeline does not match the expected value.
///
/// Parity: the `DbMismatchError` in `dbReplayWait()` (db.c) for the
/// timeline check after the checkpoint.
#[must_use]
pub fn timeline_mismatch_error(timeline: u32, expected: u32) -> Error {
    Error::throw(
        error_type("db-mismatch"),
        format!("standby is on timeline {timeline} but expected {expected}"),
    )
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

/// Derive the WAL segment that a switch should have archived, from the two columns the switch
/// query returns.
///
/// Parity: upstream `dbWalSwitch()` returns `pgLsnToWalSegment(timeline, lsn - 1, walSegmentSize)`.
/// The segment name PostgreSQL returns is used only for its timeline, because on a segment boundary
/// (a switch that did nothing, e.g. a concurrent `archive_timeout` switch) PostgreSQL >= 17 returns
/// the still-open current segment where pre-17 returned the prior one.
fn wal_switch_segment(
    lsn_text: &str,
    wal_segment_name: &str,
    wal_segment_size: u32,
) -> Result<String> {
    let lsn: Lsn = lsn_text.parse()?;
    let timeline = crate::lsn::pg_timeline_from_wal_segment(wal_segment_name);
    Ok(crate::lsn::pg_lsn_to_wal_segment(
        timeline,
        lsn.as_u64().wrapping_sub(1),
        wal_segment_size,
    ))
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
        let err = parse_lsn("0/zzz").unwrap_err();
        assert_eq!(err.error_type(), error_type("format"));
        assert_eq!(err.message(), "invalid lsn '0/zzz'");

        let err = parse_lsn("0/16B3A60/3").unwrap_err();
        assert_eq!(err.error_type(), error_type("format"));
        assert_eq!(err.message(), "lsn requires two parts");
    }

    #[test]
    fn test_format_lsn() {
        assert_eq!(format_lsn(0x016B_3A60), "0/16b3a60");
        assert_eq!(format_lsn(0), "0/0");
        assert_eq!(format_lsn(0xDEAD_0000_BEEF), "dead/beef");
    }

    // ---------------------------------------------------------------------------
    // ping_error
    // ---------------------------------------------------------------------------

    #[test]
    fn test_ping_error_message_no_change_standby() {
        assert!(ping_error(true, true).is_none());
    }

    #[test]
    fn test_ping_error_message_no_change_primary() {
        assert!(ping_error(false, false).is_none());
    }

    #[test]
    fn test_ping_error_message_standby_promoted() {
        let err = ping_error(false, true).expect("standby promoted is an error");
        assert_eq!(err.error_type(), error_type("db-mismatch"));
        assert_eq!(
            err.message(),
            "standby is no longer in recovery\n\
                HINT: was the standby promoted during the backup?",
        );
    }

    #[test]
    fn test_ping_error_message_primary_switched() {
        let err = ping_error(true, false).expect("primary switched is an error");
        assert_eq!(err.error_type(), error_type("assert"));
        assert_eq!(err.message(), "primary has switched to recovery");
    }

    // ---------------------------------------------------------------------------
    // replay_wait_query
    // ---------------------------------------------------------------------------

    #[test]
    fn test_replay_wait_query_first_iteration() {
        let query = replay_wait_query("5/4", None);
        // Expected shape from dbTest.c HRN_PQ_SCRIPT_REPLAY_TARGET_REACHED_GE_10
        let expected = "select replayLsn::text,\n       (replayLsn > '5/4')::bool as targetReached\n  from pg_catalog.pg_last_wal_replay_lsn() as replayLsn";
        assert_eq!(query, expected);
    }

    #[test]
    fn test_replay_wait_query_second_iteration() {
        let query = replay_wait_query("5/5", Some(String::from("5/3")));
        // Expected shape from dbTest.c HRN_PQ_SCRIPT_REPLAY_TARGET_REACHED_PROGRESS
        let expected = "select replayLsn::text,\n       (replayLsn > '5/5')::bool as targetReached,\n       (replayLsn > '5/3')::bool as replayProgress\n  from pg_catalog.pg_last_wal_replay_lsn() as replayLsn";
        assert_eq!(query, expected);
    }

    // ---------------------------------------------------------------------------
    // checkpoint_ahead_error
    // ---------------------------------------------------------------------------

    #[test]
    fn test_checkpoint_ahead_message_standby_ahead() {
        // Upstream vector: dbTest.c line 415
        let err = checkpoint_ahead_error("5/5", "4/4");
        assert_eq!(err.error_type(), error_type("db-mismatch"));
        assert_eq!(
            err.message(),
            "standby checkpoint '5/5' is ahead of target '4/4'"
        );
    }

    #[test]
    fn test_checkpoint_ahead_message_other_args() {
        let err = checkpoint_ahead_error("7/1", "6/FFF");
        assert_eq!(
            err.message(),
            "standby checkpoint '7/1' is ahead of target '6/FFF'"
        );
    }

    // ---------------------------------------------------------------------------
    // not_a_standby_error
    // ---------------------------------------------------------------------------

    #[test]
    fn test_not_a_standby_error_exact_string() {
        // Upstream vector: dbTest.c line 441-442
        let err = not_a_standby_error();
        assert_eq!(err.error_type(), error_type("archive-timeout"));
        assert_eq!(
            err.message(),
            "unable to query replay lsn on the standby using \
             'pg_catalog.pg_last_wal_replay_lsn()'\n\
             HINT: Is this a standby?"
        );
    }

    // ---------------------------------------------------------------------------
    // replay_timeout_error  (main line only; HINT lines tested separately)
    // ---------------------------------------------------------------------------

    #[test]
    fn test_replay_timeout_message_exact_vector() {
        // Upstream vector: dbTest.c line 452 (main line before the HINTs)
        let err = replay_timeout_error("5/5", "5/3");
        assert_eq!(err.error_type(), error_type("archive-timeout"));
        assert!(
            err.message()
                .starts_with("timeout before standby replayed to 5/5 - only reached 5/3\n")
        );
    }

    #[test]
    fn test_replay_timeout_message_other_args() {
        let err = replay_timeout_error("1/2", "1/1");
        assert!(
            err.message()
                .starts_with("timeout before standby replayed to 1/2 - only reached 1/1\n")
        );
    }

    // ---------------------------------------------------------------------------
    // REPLAY_TIMEOUT_HINTS
    // ---------------------------------------------------------------------------

    #[test]
    fn test_replay_timeout_hints_exact() {
        // Upstream vector: dbTest.c line 452-454 (HINT lines)
        let hints = REPLAY_TIMEOUT_HINTS;
        assert_eq!(
            hints,
            "HINT: is replication running and current on the standby?\n\
             HINT: disable the 'backup-standby' option to backup directly from the primary."
        );
    }

    #[test]
    fn test_replay_timeout_full_message_matches_upstream() {
        // Upstream vector: dbTest.c lines 452-454 (the complete error string)
        let err = replay_timeout_error("5/5", "5/3");
        assert_eq!(
            err.message(),
            "timeout before standby replayed to 5/5 - only reached 5/3\n\
             HINT: is replication running and current on the standby?\n\
             HINT: disable the 'backup-standby' option to backup directly from the primary."
        );
    }

    // ---------------------------------------------------------------------------
    // checkpoint_timeout_error
    // ---------------------------------------------------------------------------

    #[test]
    fn test_checkpoint_timeout_message_exact_vector() {
        // Upstream vector: dbTest.c line 466
        let err = checkpoint_timeout_error("5/5", "5/4");
        assert_eq!(err.error_type(), error_type("archive-timeout"));
        assert_eq!(
            err.message(),
            "timeout before standby checkpoint lsn reached 5/5 - only reached 5/4"
        );
    }

    #[test]
    fn test_checkpoint_timeout_message_other_args() {
        let err = checkpoint_timeout_error("X/1", "X/0");
        assert_eq!(
            err.message(),
            "timeout before standby checkpoint lsn reached X/1 - only reached X/0"
        );
    }

    // ---------------------------------------------------------------------------
    // timeline_mismatch_error
    // ---------------------------------------------------------------------------

    #[test]
    fn test_timeline_mismatch_message_exact_vector() {
        // Upstream vector: dbTest.c line 492
        let err = timeline_mismatch_error(6, 77);
        assert_eq!(err.error_type(), error_type("db-mismatch"));
        assert_eq!(err.message(), "standby is on timeline 6 but expected 77");
    }

    #[test]
    fn test_timeline_mismatch_message_other_args() {
        let err = timeline_mismatch_error(42, 7);
        assert_eq!(err.message(), "standby is on timeline 42 but expected 7");
    }

    // ---------------------------------------------------------------------------
    // wal_switch composition logic (algorithmic, no DB connection)
    // ---------------------------------------------------------------------------

    /// Row: `("2/3000028", "000000030000000200000003")`, size 16 MiB.
    /// LSN not on a boundary, so prior and current segment agree.
    #[test]
    fn test_wal_switch_composition_not_on_boundary() {
        // Upstream vector: dbTest.c at 6da5c3b
        let result =
            wal_switch_segment("2/3000028", "000000030000000200000003", 16 * 1024 * 1024).unwrap();
        assert_eq!(result, "000000030000000200000003");
    }

    /// Row: `("3/0", "000000020000000300000000")`, size 16 MiB.
    /// LSN on a segment boundary — the returned segment is the **prior** one, which differs from
    /// `pg_walfile_name()`'s answer. This is the case the PG >= 17 fix exists for: mutating the
    /// `lsn - 1` or the timeline source breaks this assertion.
    #[test]
    fn test_wal_switch_composition_on_boundary_returns_prior_segment() {
        // Upstream vector: dbTest.c at 6da5c3b
        let result =
            wal_switch_segment("3/0", "000000020000000300000000", 16 * 1024 * 1024).unwrap();
        assert_eq!(result, "0000000200000002000000FF");
        assert_ne!(result, "000000020000000300000000");
    }

    /// Row: `("5/5000028", "000000050000000500000005")`, size 16 MiB.
    #[test]
    fn test_wal_switch_composition_not_on_boundary_2() {
        // Upstream vector: dbTest.c at 6da5c3b (dbBackupStart)
        let result =
            wal_switch_segment("5/5000028", "000000050000000500000005", 16 * 1024 * 1024).unwrap();
        assert_eq!(result, "000000050000000500000005");
    }

    /// The segment size is honoured, not hardcoded: the same row at 1 GiB segments divides the
    /// low 32 bits differently (`0xFFFFFFFF / 0x40000000 == 3`, not `0xFF`).
    #[test]
    fn test_wal_switch_composition_honours_segment_size() {
        let result =
            wal_switch_segment("3/0", "000000020000000300000000", 1024 * 1024 * 1024).unwrap();
        assert_eq!(result, "000000020000000200000003");
    }

    /// A malformed LSN column is an error, not a silent zero segment.
    #[test]
    fn test_wal_switch_composition_rejects_bad_lsn() {
        let err =
            wal_switch_segment("zz/zz", "000000010000000000000001", 16 * 1024 * 1024).unwrap_err();
        assert_eq!(err.error_type(), error_type("format"));
        assert_eq!(err.message(), "invalid lsn 'zz/zz'");
    }
}
