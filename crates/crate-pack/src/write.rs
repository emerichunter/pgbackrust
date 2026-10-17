//! The pack writer, ported from `src/common/type/pack.c`.
//!
//! `PackWrite` serializes values into the pack wire format one field at a time
//! (begin/append/end over the pack types). There are two sink modes exactly like upstream:
//!
//! - [`PackWrite::new`] builds the pack in memory (`pckWriteNew`, pack.c:1289-1310);
//! - [`PackWrite::new_io`] writes through an IO with an internal buffer (`pckWriteNewIo`,
//!   pack.c:1242-1262).
//!
//! The bytes written are identical in both modes; the IO mode only changes buffering, exactly
//! like upstream where the internal buffer is flushed to the IO in chunks.
//!
//! All functions take the field id / default policy through [`crate::param::WriteParam`] or
//! [`crate::param::IdParam`] (see the crate docs for the mapping from the upstream var-param
//! idiom) and return the writer for chaining.

use crate_error::Result;
use crate_types::Buffer;

use crate::io::PackIoWrite;
use crate::pack_type::TypeMap;
use crate::param::{IdParam, WriteParam};
use crate::stack::{Container, TagStack};
use crate::varint::{encode_varint, throw_assert, zigzag_i32, zigzag_i64};

/// The pack writer.
///
/// A pack is built by writing fields (in ascending field id order, or with explicit ids) followed
/// by [`PackWrite::write_end`]. Only then is the pack complete; `result()` returns the bytes.
#[derive(Debug)]
pub struct PackWrite<'a> {
    /// Where the encoded bytes go.
    sink: Sink<'a>,
    /// Container stack: the implicit root object plus each opened array/object.
    stack: TagStack,
}

/// Where encoded bytes go.
///
/// Mirrors the upstream `buffer` (memory) vs `buffer` + `write` (IO) pair on `PackWrite`.
enum Sink<'a> {
    /// In-memory construction via [`PackWrite::new`] (`pckWriteNew`).
    Memory(Vec<u8>),
    /// IO-backed construction via [`PackWrite::new_io`] (`pckWriteNewIo`): `buffer` holds the
    /// bytes that have not been flushed to `io` yet.
    Io {
        /// The IO the pack is written to.
        io: &'a mut dyn PackIoWrite,
        /// Internal buffer holding unwritten bytes, sized `buffer_size` like the upstream
        /// `bufNew(ioBufferSize())`.
        buffer: Vec<u8>,
        /// Flush threshold, the upstream `ioBufferSize()`.
        buffer_size: usize,
    },
}

// Manual `Debug` for `Sink` because the `Io` variant holds `dyn PackIoWrite` which is not `Debug`.
impl<'a> core::fmt::Debug for Sink<'a> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Memory(buf) => f.debug_tuple("Memory").field(buf).finish(),
            Self::Io { buffer, .. } => f.debug_struct("Io").field("buffer", buffer).finish(),
        }
    }
}

impl<'a> PackWrite<'a> {
    /// Create a new in-memory pack writer.
    ///
    /// Mirrors `pckWriteNewP()` (pack.c:1289-1310): `size` is the initial buffer size and `0`
    /// uses `PACK_EXTRA_MIN` (128 bytes). The initial size never affects the bytes produced.
    #[must_use]
    pub fn new(size: usize) -> Self {
        Self {
            sink: Sink::Memory(Vec::with_capacity(if size == 0 { 128 } else { size })),
            stack: TagStack::new(),
        }
    }

    /// Create a new IO-backed pack writer.
    ///
    /// Mirrors `pckWriteNewIo()` (pack.c:1242-1262): bytes are buffered internally and flushed
    /// to `io` in chunks. `buffer_size` is the internal buffer size; upstream gets it from the
    /// `ioBufferSize()` global (the test harness sets it to 3). Any `buffer_size` produces the
    /// same bytes on the IO.
    pub fn new_io(io: &'a mut dyn PackIoWrite, buffer_size: usize) -> Self {
        Self {
            sink: Sink::Io {
                io,
                buffer: Vec::with_capacity(buffer_size),
                buffer_size,
            },
            stack: TagStack::new(),
        }
    }

    /// Write a null field.
    ///
    /// Nulls are not stored on the wire; the field id is merely skipped. Mirrors `pckWriteNull()`
    /// (pack.c:1103-1108), which takes no parameters.
    pub fn write_null(&mut self) -> Result<&mut Self> {
        self.stack.top_mut().null_total += 1;
        Ok(self)
    }
    /// Begin an array, mirroring `pckWriteArrayBeginP()` (pack.c:1128-1137).
    ///
    /// # Errors
    /// AssertError when `param.id` is not greater than the last written id.
    pub fn write_array_begin(&mut self, param: IdParam) -> Result<&mut Self> {
        self.write_tag(TypeMap::Array, param.id(), 0)?;
        self.stack.push(Container::array());
        Ok(self)
    }

    /// End an array, mirroring `pckWriteArrayEnd()` (pack.c:1230-1240).
    ///
    /// # Errors
    /// FormatError `not in array` when the last opened container is not an array.
    pub fn write_array_end(&mut self) -> Result<&mut Self> {
        self.stack.pop_check(TypeMap::Array)?;
        self.write_varint(0)?;
        self.stack.pop();
        Ok(self)
    }

    /// Write a binary field, mirroring `pckWriteBinP()` (pack.c:1264-1285).
    ///
    /// `None` writes a null field (a zero-length buffer writes an empty field, which is not the
    /// same thing).
    ///
    /// # Errors
    /// AssertError when `param.id` is not greater than the last written id.
    pub fn write_bin(&mut self, value: Option<&Buffer>, param: IdParam) -> Result<&mut Self> {
        if !self.write_default_null(false, value.is_none()) {
            let value = value.ok_or_else(|| throw_assert("assertion 'value != NULL' failed"))?;

            self.write_tag(TypeMap::Bin, param.id(), u64::from(!value.is_empty()))?;

            if !value.is_empty() {
                self.write_varint(value.used() as u64)?;
                self.write_bytes(value.bytes())?;
            }
        }

        Ok(self)
    }

    /// Write a boolean field, mirroring `pckWriteBoolP()` (pack.c:1101-1127).
    ///
    /// # Errors
    /// AssertError when `param.id` is not greater than the last written id.
    pub fn write_bool(&mut self, value: bool, param: WriteParam<bool>) -> Result<&mut Self> {
        if !self.write_default_null(param.default_write(), value == param.default_value()) {
            self.write_tag(TypeMap::Bool, param.id(), u64::from(value))?;
        }

        Ok(self)
    }

    /// Write an i32 field, mirroring `pckWriteI32P()` (pack.c:1170-1197).
    ///
    /// The value is zigzag-encoded on the wire. The default value is `0`.
    ///
    /// # Errors
    /// AssertError when `param.id` is not greater than the last written id.
    pub fn write_i32(&mut self, value: i32, param: WriteParam<i32>) -> Result<&mut Self> {
        if !self.write_default_null(param.default_write(), value == param.default_value()) {
            self.write_tag(TypeMap::I32, param.id(), u64::from(zigzag_i32(value)))?;
        }

        Ok(self)
    }

    /// Write an i64 field, mirroring `pckWriteI64P()` (pack.c:1170-1197).
    ///
    /// The value is zigzag-encoded on the wire. The default value is `0`.
    ///
    /// # Errors
    /// AssertError when `param.id` is not greater than the last written id.
    pub fn write_i64(&mut self, value: i64, param: WriteParam<i64>) -> Result<&mut Self> {
        if !self.write_default_null(param.default_write(), value == param.default_value()) {
            self.write_tag(TypeMap::I64, param.id(), zigzag_i64(value))?;
        }

        Ok(self)
    }

    /// Write a mode field, mirroring `pckWriteModeP()` (pack.c:1170-1197).
    ///
    /// The value is stored raw (not zigzag-encoded, unlike other integers). The default value
    /// is `0`.
    ///
    /// # Errors
    /// AssertError when `param.id` is not greater than the last written id.
    pub fn write_mode(&mut self, value: u32, param: WriteParam<u32>) -> Result<&mut Self> {
        if !self.write_default_null(param.default_write(), value == param.default_value()) {
            self.write_tag(TypeMap::Mode, param.id(), u64::from(value))?;
        }

        Ok(self)
    }

    /// Begin an object, mirroring `pckWriteObjBeginP()` (pack.c:1128-1137).
    ///
    /// # Errors
    /// AssertError when `param.id` is not greater than the last written id.
    pub fn write_obj_begin(&mut self, param: IdParam) -> Result<&mut Self> {
        self.write_tag(TypeMap::Obj, param.id(), 0)?;
        self.stack.push(Container::obj());
        Ok(self)
    }

    /// End an object, mirroring `pckWriteObjEnd()` (pack.c:1230-1240).
    ///
    /// # Errors
    /// FormatError `not in obj` when the last opened container is not an object.
    pub fn write_obj_end(&mut self) -> Result<&mut Self> {
        self.stack.pop_check(TypeMap::Obj)?;
        self.write_varint(0)?;
        self.stack.pop();
        Ok(self)
    }
    /// Write a pack (the bytes of a complete pack) as a field, mirroring `pckWritePackP()`
    /// (pack.c:1222-1229).
    ///
    /// `None` writes a null field. Pass the bytes of a pack produced by [`PackWrite::result`]
    /// (or read from a pack field).
    ///
    /// # Errors
    /// AssertError when `param.id` is not greater than the last written id.
    pub fn write_pack(&mut self, value: Option<&[u8]>, param: IdParam) -> Result<&mut Self> {
        if !self.write_default_null(false, value.is_none()) {
            let value = value.ok_or_else(|| throw_assert("assertion 'value != NULL' failed"))?;

            self.write_tag(TypeMap::Pack, param.id(), 0)?;
            self.write_varint(value.len() as u64)?;
            self.write_bytes(value)?;
        }

        Ok(self)
    }

    /// Write a string field, mirroring `pckWriteStrP()` (pack.c:1199-1221).
    ///
    /// The value is a byte string (packs do not require UTF-8). `None` writes a null field;
    /// note that an empty string is a real field while `None` is only a skipped id, like
    /// upstream where `pckWriteStrP(packWrite, NULL, .defaultWrite = true)` is invalid.
    ///
    /// The default value is `None`; `WriteParam::DefaultValue(Some(b""))` mirrors
    /// `.defaultValue = STRDEF("")`.
    ///
    /// # Errors
    /// AssertError when `param.id` is not greater than the last written id.
    pub fn write_str(
        &mut self,
        value: Option<&[u8]>,
        param: WriteParam<Option<&[u8]>>,
    ) -> Result<&mut Self> {
        if !self.write_default_null(param.default_write(), value == param.default_value()) {
            let value = value.ok_or_else(|| throw_assert("assertion 'value != NULL' failed"))?;

            self.write_tag(TypeMap::Str, param.id(), u64::from(!value.is_empty()))?;

            if !value.is_empty() {
                self.write_varint(value.len() as u64)?;
                self.write_bytes(value)?;
            }
        }

        Ok(self)
    }

    /// Write a StringId field, mirroring `pckWriteStrIdP()` (pack.c:1170-1197).
    ///
    /// The value is the unsigned StringId; pass e.g. [`crate::PackType::tag`]. The default
    /// value is `0`.
    ///
    /// # Errors
    /// AssertError when `param.id` is not greater than the last written id.
    pub fn write_str_id(&mut self, value: u64, param: WriteParam<u64>) -> Result<&mut Self> {
        if !self.write_default_null(param.default_write(), value == param.default_value()) {
            self.write_tag(TypeMap::StrId, param.id(), value)?;
        }

        Ok(self)
    }

    /// Write a string list field, mirroring `pckWriteStrLstP()` (pack.c:1275-1285): an array of
    /// strings. `None` writes a null field; an empty slice writes an empty array.
    ///
    /// # Errors
    /// AssertError when `param.id` is not greater than the last written id.
    pub fn write_str_lst(
        &mut self,
        value: Option<&[Vec<u8>]>,
        param: IdParam,
    ) -> Result<&mut Self> {
        if !self.write_default_null(false, value.is_none()) {
            let value = value.ok_or_else(|| throw_assert("assertion 'value != NULL' failed"))?;

            self.write_array_begin(param)?;

            for item in value {
                self.write_str(Some(item), WriteParam::Default)?;
            }

            self.write_array_end()?;
        }

        Ok(self)
    }

    /// Write a time field, mirroring `pckWriteTimeP()` (pack.c:1170-1197).
    ///
    /// The value is zigzag-encoded like the other signed types. The default value is `0`.
    ///
    /// # Errors
    /// AssertError when `param.id` is not greater than the last written id.
    pub fn write_time(&mut self, value: i64, param: WriteParam<i64>) -> Result<&mut Self> {
        if !self.write_default_null(param.default_write(), value == param.default_value()) {
            self.write_tag(TypeMap::Time, param.id(), zigzag_i64(value))?;
        }

        Ok(self)
    }

    /// Write a u32 field, mirroring `pckWriteU32P()` (pack.c:1170-1197). The default value is `0`.
    ///
    /// # Errors
    /// AssertError when `param.id` is not greater than the last written id.
    pub fn write_u32(&mut self, value: u32, param: WriteParam<u32>) -> Result<&mut Self> {
        if !self.write_default_null(param.default_write(), value == param.default_value()) {
            self.write_tag(TypeMap::U32, param.id(), u64::from(value))?;
        }

        Ok(self)
    }

    /// Write a u64 field, mirroring `pckWriteU64P()` (pack.c:1170-1197). The default value is `0`.
    ///
    /// # Errors
    /// AssertError when `param.id` is not greater than the last written id.
    pub fn write_u64(&mut self, value: u64, param: WriteParam<u64>) -> Result<&mut Self> {
        if !self.write_default_null(param.default_write(), value == param.default_value()) {
            self.write_tag(TypeMap::U64, param.id(), value)?;
        }

        Ok(self)
    }

    /// End the pack, mirroring `pckWriteEndP()` (pack.c:1146-1168).
    ///
    /// Writes the root object terminator (`0x00`) and, for IO-backed writers, flushes the
    /// internal buffer to the IO. `result()` is then available.
    ///
    /// # Errors
    /// AssertError when any container is still open (all arrays/objects must be ended).
    pub fn write_end(&mut self) -> Result<&mut Self> {
        // The stack always holds the implicit root container, so depth 1 means no container is
        // open. Upstream's counter excludes the root and asserts 0 (pckWriteEnd, pack.c:1911).
        if self.stack.depth() != 1 {
            return Err(throw_assert("assertion 'tagStack.depth == 0' failed"));
        }

        self.write_varint(0)?;

        if let Sink::Io { io, buffer, .. } = &mut self.sink {
            if !buffer.is_empty() {
                io.write(buffer)?;
                buffer.clear();
            }
        }

        Ok(self)
    }

    /// Get the bytes written so far, mirroring `pckWriteResult()` (pack.c:1141-1145).
    ///
    /// Intended for in-memory writers after [`PackWrite::write_end`]; returns the internal
    /// buffer, so for IO-backed writers it is empty after the final flush (the pack bytes are
    /// on the IO). The return type is `&[u8]` so a pack can be embedded with
    /// [`PackWrite::write_pack`] without copying.
    #[must_use]
    pub fn result(&self) -> &[u8] {
        match &self.sink {
            Sink::Memory(bytes) => bytes,
            Sink::Io { buffer, .. } => buffer,
        }
    }

    // -----------------------------------------------------------------------------------------------------------------------
    // Internal implementation
    // -----------------------------------------------------------------------------------------------------------------------

    /// Store a tag + value, mirroring `pckWriteTag()` (pack.c:962-1033).
    ///
    /// This is the heart of the wire format: a single tag byte holds the type map id in the
    /// high nibble and as much of the field id delta and value as fits in the low bits, with
    /// varint bytes for the overflow (see pack.h:25-90 for the layout).
    fn write_tag(&mut self, type_map: TypeMap, id: u32, value: u64) -> Result<()> {
        // Copy the current container state to avoid borrowing conflicts
        let id_last = self.stack.top().id_last;
        let null_total = self.stack.top().null_total;

        // Determine the field id when not specified
        let id = if id == 0 {
            id_last + null_total + 1
        } else {
            // An explicit id must be greater than the last id or an error is raised (this is a
            // CHECK(AssertError, ...) upstream)
            if id <= id_last {
                return Err(throw_assert("field id must be greater than last id"));
            }

            id
        };

        self.stack.top_mut().null_total = 0;

        // Field id comparison delta from the last id
        let tag_id = id - id_last - 1;

        // Set the type in the high nibble of the tag; extended types (>= 15) spill the remainder
        // into a varint byte after the tag
        let mut tag: u8 = if type_map.is_extended() {
            0xF0
        } else {
            (type_map as u8) << 4
        };

        // How much of the id delta and value fit in the tag, mirroring the three branches of
        // pckWriteTag(): valueMultiBit types store a 1- or 2-bit value, valueSingleBit types
        // store one bit, containers store only the id
        let (value, tag_id) = if type_map.value_multi_bit() {
            // Values that fit in the tag (0-1) leave the value bit in the tag and shift the rest
            // of the id delta by one bit
            if value < 2 {
                tag |= (value as u8 & 0x1) << 2;
                tag |= (tag_id & 0x1) as u8;

                let tag_id = tag_id >> 1;
                if tag_id > 0 {
                    tag |= 0x2;
                }

                (value >> 1, tag_id)
            }
            // Larger values are stored after the tag; the id delta keeps two low bits in the tag
            else {
                tag |= 0x8;
                tag |= (tag_id & 0x3) as u8;

                let tag_id = tag_id >> 2;
                if tag_id > 0 {
                    tag |= 0x4;
                }

                (value, tag_id)
            }
        } else if type_map.value_single_bit() {
            // One value bit in the tag; id delta keeps two low bits
            tag |= (value as u8 & 0x1) << 3;
            tag |= (tag_id & 0x3) as u8;

            let tag_id = tag_id >> 2;
            if tag_id > 0 {
                tag |= 0x4;
            }

            (value >> 1, tag_id)
        } else {
            // Containers (and the pack type) have no meaningful value; the id delta keeps three
            // low bits in the tag
            tag |= (tag_id & 0x7) as u8;

            let tag_id = tag_id >> 3;
            if tag_id > 0 {
                tag |= 0x8;
            }

            (0, tag_id)
        };

        // Write the tag byte
        self.write_bytes(&[tag])?;

        // Write the remaining type map id for extended types
        if type_map.is_extended() {
            self.write_varint(u64::from(type_map as u8 - 0xF))?;
        }

        // Write high order bits of the field id delta
        if tag_id > 0 {
            self.write_varint(u64::from(tag_id))?;
        }

        // Write high order bits of the value
        if value > 0 {
            self.write_varint(value)?;
        }

        self.stack.top_mut().id_last = id;

        Ok(())
    }

    /// Whether the field should be skipped as null, mirroring `pckWriteDefaultNull()`
    /// (pack.c:1066-1099).
    ///
    /// A field is null when the value equals the default and `defaultWrite` is false; nulls are
    /// counted so the next implicit field id skips over them.
    fn write_default_null(&mut self, default_write: bool, default_equal: bool) -> bool {
        if !default_write && default_equal {
            self.stack.top_mut().null_total += 1;
            return true;
        }

        false
    }

    /// Write a varint-128 value, mirroring the `pckWriteU64Internal()` path for the writer
    /// (pack.c:939-952), which routes into `cvtUInt64ToVarInt128()` plus `pckWriteBuffer()`.
    fn write_varint(&mut self, value: u64) -> Result<()> {
        let mut buffer = [0_u8; 10];
        let len = encode_varint(value, &mut buffer);
        self.write_bytes(&buffer[..len])
    }

    /// Append bytes to the sink, mirroring `pckWriteBuffer()` (pack.c:920-938).
    ///
    /// For IO-backed writers the bytes go into the internal buffer, which is flushed to the IO
    /// when full (the chunking never changes the bytes the IO receives, matching the upstream
    /// ioBufferWrite target).
    fn write_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        match &mut self.sink {
            Sink::Memory(buffer) => buffer.extend_from_slice(bytes),
            Sink::Io {
                io,
                buffer,
                buffer_size,
            } => {
                // Copy into the internal buffer when it fits, otherwise flush and either fill the
                // buffer or write through
                if buffer.len() + bytes.len() <= *buffer_size {
                    buffer.extend_from_slice(bytes);
                } else {
                    if !buffer.is_empty() {
                        io.write(buffer)?;
                        buffer.clear();
                    }

                    if buffer.len() + bytes.len() <= *buffer_size {
                        buffer.extend_from_slice(bytes);
                    } else {
                        io.write(bytes)?;
                    }
                }
            }
        }

        Ok(())
    }
}
