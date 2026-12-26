//! PgBackRust port of pgBackRest `src/command/`.
//!
//! # Modules
//! - [`command`] — command lifecycle (`cmdInit`, `cmdBegin`, `cmdOption`, `cmdEnd`)
//! - [`async_exec`] — async process execution (`cmdAsyncExec`)
//! - [`info`] — info command rendering (`cmdInfo`)
//! - [`check`] — repository checks (`cmdCheck`, info-file checks, `check --report`)
//! - [`stanza`] — stanza lifecycle commands (`cmdStanzaCreate`)
//! - [`restore`] — backup restore (`cmdRestore`), file materialisation, recovery configuration
//! - [`restore_timeline`] — timeline verification for restore
//! - [`restore_recovery`] — recovery file generation (`postgresql.auto.conf` / `recovery.conf`)
//! - [`expire`] — backup expiration (`cmdExpire`): retention, adhoc/oldest expiration
//! - [`annotate`] — backup annotation (`cmdAnnotate`)
//! - [`manifest`] — manifest rendering (`cmdManifest`)
//! - [`control`] — the `start`/`stop` stop-file commands (`cmdStart`, `cmdStop`)

#![allow(missing_docs, missing_debug_implementations)]

pub mod annotate;
pub mod archive;
pub mod async_exec;
pub mod backup;
pub mod block_checksum;
pub mod block_delta;
pub mod block_incr;
pub mod block_map;
pub mod check;
pub mod command;
pub mod control;
pub mod db;
pub mod expire;
pub mod info;
pub mod local;
pub mod lock;
pub mod manifest;
pub mod page_checksum;
pub mod remote;
pub mod repo;
pub mod restore;
pub mod restore_recovery;
pub mod restore_sync;
pub mod restore_timeline;
pub mod role;
pub mod stanza;
