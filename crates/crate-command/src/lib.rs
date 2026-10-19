//! PgBackRust port of pgBackRest `src/command/`.
//!
//! # Modules
//! - [`command`] — command lifecycle (`cmdInit`, `cmdBegin`, `cmdOption`, `cmdEnd`)
//! - [`async_exec`] — async process execution (`cmdAsyncExec`)
//! - [`info`] — info command rendering (`cmdInfo`)

#![allow(missing_docs, missing_debug_implementations)]

pub mod async_exec;
pub mod command;
pub mod info;
