//! # crate-pack — PgBackRust pack wire-format codec
//!
//! Faithful reimplementation of the pgBackRest pack type (`src/common/type/pack.c` and `.h`).
//!
//! The pack format is a compact, tag-delimited binary encoding used for configuration,
//! manifests, protocol messages, and info files. Every byte-level detail — type tags,
//! varint framing, zigzag signed integers, tag nibble layout — matches the upstream
//! spec byte-for-byte (see [`pack_type`] for the tag assignments and [`write`] for the
//! tag-byte construction).
//!
//! ## Reader (`PackRead`) and writer (`PackWrite`)
//!
//! Both support an in-memory cursor (the primary path) and an IO-backed variant.
//! See [`PackWrite::new_io`] and [`PackRead::new_io`] for the IO interface.
//!
//! ## C var-param mapping
//!
//! The C var-param idiom (`PckWriteBoolParam`, `PckReadU64Param`, …) maps to
//! [`param::WriteParam`], [`param::ReadParam`], and [`param::IdParam`] — one enum per
//! upstream struct, with variants for every combination of the C fields.
//!
//! ## IO trait deferral
//!
//! The IO-backed reader/writer are implemented with the minimal [`io::PackIoRead`] /
//! [`io::PackIoWrite`] traits. When the generic `crate-io` exists, those traits can be
//! implemented for its `IoRead`/`IoWrite` without any change to this crate's output bytes.
//!
//! ## Wire format summary
//!
//! See `src/common/type/pack.h` in the upstream mirror for the authoritative layout.
//! Key points:
//!
//! - Every field begins with a tag byte: high nibble = type map id, low bits = field id
//!   delta and value.
//! - Field ids are deltas from the previous id. `0` terminates a container.
//! - Integers are varint-128 encoded. Signed integers use zigzag.
//! - Strings and binary blobs are size-prefixed with a varint.

pub mod io;
pub mod pack_type;
pub mod param;
pub mod read;
pub mod stack;
pub mod varint;
pub mod write;

pub use param::{IdParam, ReadParam, WriteParam};
pub use read::PackRead;
pub use write::PackWrite;
