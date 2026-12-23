//! PgBackRust port of pgBackRest `src/db/helper.c`.
//!
//! # Parity
//! - `db_get` — discover the primary (and, when required, a standby) by connecting to every
//!   configured `pg[N]` cluster and checking `pg_is_in_recovery()` (`dbGet()`, helper.c:76-172).
//! - `db_get_idx` — build and open one `pg[N]` session from configuration (`dbGetIdx()`,
//!   helper.c:22-56).
//!
//! Upstream keeps the database helper in `src/db/helper.c`, next to `db.c`. This port puts the
//! config-aware helper in the command layer because the session object (`crate-postgres::db::Db`)
//! deliberately has no configuration dependency; the command layer is where the option values
//! live. Remote clusters (`protocolRemoteGet`) are not ported here — only local sockets exist in
//! this checkpoint, which is the same boundary the rest of the command layer observes.

use std::path::Path;

use crate_config::ConfigOption;
use crate_config::ConfigOptionGroup;
use crate_config::config::{
    cfg_option_group_idx_total, cfg_option_group_name, cfg_option_idx_str, cfg_option_idx_test,
    cfg_option_idx_uint,
};
use crate_error::{Error, Result, error_type};
use crate_log::log_warn;
use crate_postgres::db::Db;

/// The result of [`db_get`]: the primary cluster and, when one was found or required, a standby.
///
/// Mirrors `DbGetResult` (`db/helper.h:20-26`). The `Option` mirrors the nullable `Db *`; the
/// index is only meaningful when the corresponding session is present.
#[derive(Debug)]
pub struct DbGetResult {
    /// The primary connection, or `None` when `primary_required` was false and none was found.
    pub primary: Option<Db>,
    /// The `pg[N]` index of the primary.
    pub primary_idx: usize,
    /// The standby connection, or `None` when no standby was found.
    pub standby: Option<Db>,
    /// The `pg[N]` index of the standby.
    pub standby_idx: usize,
}

/// The operating-system user name the peer connection authenticates as when `pg-user` is unset.
///
/// Upstream leaves the user null and lets libpq resolve it from the environment; this port has to
/// name the user explicitly, so it follows the same `USER`/`LOGNAME` fallback the rest of the
/// command layer uses.
fn os_user() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "postgres".to_string())
}

/// Connect to one configured `pg[N]` cluster, mirroring `dbGetIdx()` (helper.c:22-56).
///
/// The session is built from the same options upstream reads: `pg[N]-path` is the storage the
/// control file is read from in [`Db::open_with_port`], `pg[N]-port` selects the Unix socket,
/// `pg[N]-database` names the database, and `pg[N]-user` (when set) names the role.
///
/// # Errors
/// Whatever `Db::open_with_port` raises: `db-connect` when the socket cannot be opened,
/// `db-query` when the session is rejected, and a `pg_control` error when the control file cannot
/// be read.
fn db_get_idx(pg_idx: usize) -> Result<Db> {
    let pg_path = cfg_option_idx_str(ConfigOption::PgPath, pg_idx);
    let pg_port = cfg_option_idx_uint(ConfigOption::PgPort, pg_idx) as u16;
    let pg_database = cfg_option_idx_str(ConfigOption::PgDatabase, pg_idx);

    let pg_user = if cfg_option_idx_test(ConfigOption::PgUser, pg_idx) {
        let user = cfg_option_idx_str(ConfigOption::PgUser, pg_idx);
        if user.is_empty() { os_user() } else { user }
    } else {
        os_user()
    };

    Db::open_with_port(Path::new(&pg_path), &pg_database, &pg_user, pg_port)
}

/// Discover the primary cluster and, when required, a standby, mirroring `dbGet()`
/// (helper.c:76-172).
///
/// Every configured `pg[N]` cluster is connected to in turn. A cluster that cannot be reached is
/// logged as `unable to check pg[N]: [DbConnectError] <message>` and skipped. A reachable cluster
/// is classified by `pg_is_in_recovery()`: a primary becomes the result's primary (a second one is
/// an error), and a standby is kept only when `primary_only` is false and no standby has been kept
/// yet.
///
/// `standby_required` is the `backup-standby=y` case: when true and no standby was found, the
/// lookup fails. `primary_required` controls whether a missing primary is an error.
///
/// # Errors
/// `db-connect` when more than one primary is found, when `primary_required` and no primary was
/// found, or when `standby_required` and no standby was found.
pub fn db_get(
    primary_only: bool,
    primary_required: bool,
    standby_required: bool,
) -> Result<DbGetResult> {
    let mut result = DbGetResult {
        primary: None,
        primary_idx: 0,
        standby: None,
        standby_idx: 0,
    };

    for pg_idx in 0..cfg_option_group_idx_total(ConfigOptionGroup::Pg) {
        let db = match db_get_idx(pg_idx) {
            Ok(db) => db,
            Err(error) => {
                log_warn(
                    "db/helper",
                    "dbGet",
                    &format!(
                        "unable to check {}: [{}] {}",
                        cfg_option_group_name(ConfigOptionGroup::Pg, pg_idx),
                        error.error_type().ident,
                        error.message()
                    ),
                )?;
                continue;
            }
        };

        if db.is_standby() {
            // If a standby has not already been found then assign it, else close the connection
            // since we do not need it (helper.c:130-140).
            if result.standby.is_none() && !primary_only {
                result.standby_idx = pg_idx;
                result.standby = Some(db);
            }
        } else {
            // Error if more than one primary was found (helper.c:145-148).
            if result.primary.is_some() {
                return Err(Error::throw(
                    error_type("db-connect"),
                    "more than one primary cluster found",
                ));
            }

            result.primary_idx = pg_idx;
            result.primary = Some(db);
        }
    }

    if result.primary.is_none() && primary_required {
        return Err(Error::throw(
            error_type("db-connect"),
            "unable to find primary cluster - cannot proceed\n\
             HINT: are all available clusters in recovery?",
        ));
    }

    if result.standby.is_none() && standby_required {
        return Err(Error::throw(
            error_type("db-connect"),
            "unable to find standby cluster - cannot proceed",
        ));
    }

    Ok(result)
}
