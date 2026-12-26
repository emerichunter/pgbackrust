//! The pack fuzz target, mirroring upstream `test/fuzz/pack.c`.
//!
//! Upstream builds a `PackRead` over the input and walks every field, recursing into arrays,
//! objects and nested packs; invalid input throws an `Error` that is discarded, an assertion or a
//! sanitizer report aborts. This target reproduces the walk against the port's `crate-pack` reader
//! and adds the round-trip upstream's `packTest.c` asserts: a pack the reader accepts must
//! re-serialize and re-read to the same field tree.
//!
//! The port's pack reader returns `Result`, so "invalid input" is an `Err`. An `Err` is expected
//! unless its error type is fatal (upstream's `CATCH_FATAL` aborts), and a panic is always a bug.

use crate::Outcome;
use crate::silent::catch_quiet;
use crate_error::Result;
use crate_pack::pack_type::PackType;
use crate_pack::{IdParam, PackRead, PackWrite, ReadParam, WriteParam};
use crate_types::Buffer;

/// One parsed pack field: its id and value.
#[derive(Debug, PartialEq, Eq)]
struct Field {
    id: u32,
    node: Node,
}

/// A parsed pack value, one variant per `PackType`.
#[derive(Debug, PartialEq, Eq)]
enum Node {
    Bool(bool),
    I32(i32),
    I64(i64),
    Mode(u32),
    StrId(u64),
    Time(i64),
    U32(u32),
    U64(u64),
    Str(Vec<u8>),
    Bin(Vec<u8>),
    Pack(Vec<Field>),
    Array(Vec<Field>),
    Obj(Vec<Field>),
}

/// Walk every field of the container, recursing as upstream `fuzzPackRead` does.
fn walk(read: &mut PackRead<'_>) -> Result<Vec<Field>> {
    let mut fields = Vec::new();

    while read.read_next()? {
        let id = read.read_id()?;
        let node = match read.read_type()? {
            PackType::Array => {
                read.read_array_begin(IdParam::Id(id))?;
                let inner = walk(read)?;
                read.read_array_end()?;
                Node::Array(inner)
            }
            PackType::Obj => {
                read.read_obj_begin(IdParam::Id(id))?;
                let inner = walk(read)?;
                read.read_obj_end()?;
                Node::Obj(inner)
            }
            PackType::Pack => match read.read_pack_read_const(IdParam::Id(id))? {
                Some(mut sub) => {
                    let inner = walk(&mut sub)?;
                    sub.read_end()?;
                    Node::Pack(inner)
                }
                None => Node::Pack(Vec::new()),
            },
            PackType::Bin => Node::Bin(read.read_bin(IdParam::Id(id))?.unwrap_or_default()),
            PackType::Bool => Node::Bool(read.read_bool(ReadParam::Id(id))?),
            PackType::I32 => Node::I32(read.read_i32(ReadParam::Id(id))?),
            PackType::I64 => Node::I64(read.read_i64(ReadParam::Id(id))?),
            PackType::Mode => Node::Mode(read.read_mode(ReadParam::Id(id))?),
            PackType::StrId => Node::StrId(read.read_str_id(ReadParam::Id(id))?),
            PackType::Time => Node::Time(read.read_time(ReadParam::Id(id))?),
            PackType::U32 => Node::U32(read.read_u32(ReadParam::Id(id))?),
            PackType::U64 => Node::U64(read.read_u64(ReadParam::Id(id))?),
            PackType::Str => Node::Str(read.read_str(IdParam::Id(id))?.unwrap_or_default()),
        };
        fields.push(Field { id, node });
    }

    Ok(fields)
}

/// Parse `data` as a top-level pack, reaching the end tag.
fn parse(data: &[u8]) -> Result<Vec<Field>> {
    let mut read = PackRead::new(data);
    let fields = walk(&mut read)?;
    read.read_end()?;
    Ok(fields)
}

/// Re-serialize a field tree. Explicit ids and `defaultWrite` preserve fields whose value equals
/// the type default, so the round-trip compares every field rather than only the non-default ones.
fn write_fields(write: &mut PackWrite<'_>, fields: &[Field]) -> Result<()> {
    for field in fields {
        match &field.node {
            Node::Array(inner) => {
                write.write_array_begin(IdParam::Id(field.id))?;
                write_fields(write, inner)?;
                write.write_array_end()?;
            }
            Node::Obj(inner) => {
                write.write_obj_begin(IdParam::Id(field.id))?;
                write_fields(write, inner)?;
                write.write_obj_end()?;
            }
            Node::Pack(inner) => {
                let mut sub = PackWrite::new(0);
                write_fields(&mut sub, inner)?;
                sub.write_end()?;
                write.write_pack(Some(sub.result()), IdParam::Id(field.id))?;
            }
            Node::Bin(bytes) => {
                let buffer = Buffer::from_bytes(bytes);
                write.write_bin(Some(&buffer), IdParam::Id(field.id))?;
            }
            Node::Bool(value) => {
                write.write_bool(*value, WriteParam::IdDefaultWrite(field.id))?;
            }
            Node::I32(value) => {
                write.write_i32(*value, WriteParam::IdDefaultWrite(field.id))?;
            }
            Node::I64(value) => {
                write.write_i64(*value, WriteParam::IdDefaultWrite(field.id))?;
            }
            Node::Mode(value) => {
                write.write_mode(*value, WriteParam::IdDefaultWrite(field.id))?;
            }
            Node::StrId(value) => {
                write.write_str_id(*value, WriteParam::IdDefaultWrite(field.id))?;
            }
            Node::Time(value) => {
                write.write_time(*value, WriteParam::IdDefaultWrite(field.id))?;
            }
            Node::U32(value) => {
                write.write_u32(*value, WriteParam::IdDefaultWrite(field.id))?;
            }
            Node::U64(value) => {
                write.write_u64(*value, WriteParam::IdDefaultWrite(field.id))?;
            }
            Node::Str(bytes) => {
                write.write_str(Some(bytes.as_slice()), WriteParam::IdDefaultWrite(field.id))?;
            }
        }
    }

    Ok(())
}

/// Re-serialize a field tree to wire bytes.
fn reserialize(fields: &[Field]) -> Result<Vec<u8>> {
    let mut write = PackWrite::new(0);
    write_fields(&mut write, fields)?;
    write.write_end()?;
    Ok(write.result().to_vec())
}

/// Built-in seed: the ~40-field pack upstream `packTest.c` writes and reads back.
#[must_use]
pub fn seeds() -> Vec<Vec<u8>> {
    vec![include_bytes!("../corpus/pack/packtest.bin").to_vec()]
}

/// Drive the port's pack reader/writer over `data`.
#[must_use]
pub fn check(data: &[u8]) -> Outcome {
    let fields = match catch_quiet(|| parse(data)) {
        Ok(Ok(fields)) => fields,
        Ok(Err(err)) if err.error_type().fatal => {
            return Outcome::Bug(format!(
                "pack reader raised a fatal ({}): {}",
                err.error_type().name,
                err.message()
            ));
        }
        Ok(Err(_expected)) => return Outcome::Expected,
        Err(message) => return Outcome::Bug(format!("pack reader panicked: {message}")),
    };

    // The reader accepted a whole pack; writing the tree back and reading it must reproduce it.
    let round_trip = catch_quiet(|| -> Result<bool> {
        let bytes = reserialize(&fields)?;
        let fields2 = parse(&bytes)?;
        Ok(fields == fields2)
    });

    match round_trip {
        Ok(Ok(true)) => Outcome::Ok,
        Ok(Ok(false)) => Outcome::Bug("pack round-trip changed the field tree".to_string()),
        Ok(Err(err)) => Outcome::Bug(format!(
            "pack round-trip failed on our own output ({}): {}",
            err.error_type().name,
            err.message()
        )),
        Err(message) => Outcome::Bug(format!("pack round-trip panicked: {message}")),
    }
}
