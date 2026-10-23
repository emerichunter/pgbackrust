//! PgBackRust port of pgBackRest `src/command/`.
//!
//! # Modules
//! - [`command`] — command lifecycle (`cmdInit`, `cmdBegin`, `cmdOption`, `cmdEnd`)
//! - [`async_exec`] — async process execution (`cmdAsyncExec`)
//! - [`info`] — info command rendering (`cmdInfo`)
//! - [`stanza`] — stanza lifecycle commands (`cmdStanzaCreate`)
//! - [`restore`] — backup restore (`cmdRestore`), file materialisation

#![allow(missing_docs, missing_debug_implementations)]

pub mod async_exec;
pub mod backup;
pub mod command;
pub mod info;
pub mod restore;
pub mod stanza;
