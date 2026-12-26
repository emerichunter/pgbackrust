//! The pack reader, ported from `src/common/type/pack.c` (lines 356-1220).

use std::fmt;

use crate_error::Result;

use crate::io::PackIoRead;
use crate::pack_type::{PackType, TypeMap};
use crate::param::{IdParam, ReadParam};
use crate::stack::{Container, TagStack};
use crate::varint::{decode_varint, throw_format, unzigzag_i32, unzigzag_i64};

// ---------------------------------------------------------------------------
// Source
// ---------------------------------------------------------------------------

enum Source<'a> {
    Memory {
        buf: &'a [u8],
        pos: usize,
    },
    Io {
        io: &'a mut dyn PackIoRead,
        buf: Vec<u8>,
        buf_pos: usize,
        buf_used: usize,
    },
}

impl fmt::Debug for Source<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Memory { buf, pos } => f
                .debug_struct("Source::Memory")
                .field("len", &buf.len())
                .field("pos", pos)
                .finish(),
            Self::Io {
                buf,
                buf_pos,
                buf_used,
                ..
            } => f
                .debug_struct("Source::Io")
                .field("buf_len", &buf.len())
                .field("buf_pos", buf_pos)
                .field("buf_used", buf_used)
                .finish(),
        }
    }
}

impl Source<'_> {
    fn read_buffer(&mut self, want: usize) -> Result<usize> {
        match self {
            Self::Memory { buf, pos } => {
                let remaining = buf.len().saturating_sub(*pos);
                if remaining < want {
                    if remaining < 1 {
                        return Err(throw_format("unexpected EOF"));
                    }
                    return Ok(remaining);
                }
                Ok(want)
            }
            Self::Io {
                io,
                buf,
                buf_pos,
                buf_used,
            } => {
                if *buf_pos >= *buf_used {
                    let to_read = std::cmp::min(want, buf.len());
                    if to_read == 0 {
                        return Err(throw_format("unexpected EOF"));
                    }
                    *buf_pos = 0;
                    *buf_used = 0;
                    let n = io.read(&mut buf[..to_read])?;
                    if n == 0 {
                        return Err(throw_format("unexpected EOF"));
                    }
                    *buf_used = n;
                }
                Ok(std::cmp::min(*buf_used - *buf_pos, want))
            }
        }
    }

    fn read_varint(&mut self) -> Result<u64> {
        match self {
            Self::Memory { buf, pos } => decode_varint(buf, pos),
            Self::Io {
                io,
                buf_pos,
                buf_used,
                ..
            } => {
                debug_assert!(*buf_pos >= *buf_used);
                let mut result = 0u64;
                for i in 0..10 {
                    let mut b = [0u8];
                    let n = io.read(&mut b)?;
                    if n == 0 {
                        return Err(throw_format("unexpected EOF"));
                    }
                    let byte = b[0];
                    result |= u64::from(byte & 0x7f) << (7 * i);
                    if byte < 0x80 {
                        return Ok(result);
                    }
                }
                Err(throw_format("unterminated base-128 integer"))
            }
        }
    }

    fn read_bytes(&mut self, size: usize) -> Result<Vec<u8>> {
        let mut out = vec![0u8; size];
        let mut offset = 0;
        while offset < size {
            let want = size - offset;
            let avail = self.read_buffer(want)?;
            if avail == 0 {
                return Err(throw_format("unexpected EOF"));
            }
            match self {
                Source::Memory { buf, pos } => {
                    out[offset..offset + avail].copy_from_slice(&buf[*pos..*pos + avail]);
                    *pos += avail;
                }
                Source::Io { buf, buf_pos, .. } => {
                    out[offset..offset + avail].copy_from_slice(&buf[*buf_pos..*buf_pos + avail]);
                    *buf_pos += avail;
                }
            }
            offset += avail;
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// PackRead
// ---------------------------------------------------------------------------

/// The pack reader — deserializes pack wire format.
pub struct PackRead<'a> {
    source: Source<'a>,
    tag_next_id: u32,
    tag_next_type_map: TypeMap,
    tag_next_value: u64,
    tag_next_size: usize,
    stack: TagStack,
    finished: bool,
}

impl fmt::Debug for PackRead<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PackRead")
            .field("source", &self.source)
            .field("tag_next_id", &self.tag_next_id)
            .field("tag_next_type_map", &self.tag_next_type_map)
            .field("tag_next_value", &self.tag_next_value)
            .field("tag_next_size", &self.tag_next_size)
            .field("stack", &self.stack)
            .field("finished", &self.finished)
            .finish()
    }
}

impl<'a> PackRead<'a> {
    /// Create a memory-backed reader (`pckReadNewC`).
    #[must_use]
    pub fn new(buffer: &'a [u8]) -> Self {
        Self {
            source: Source::Memory {
                buf: buffer,
                pos: 0,
            },
            tag_next_id: 0,
            tag_next_type_map: TypeMap::Unknown,
            tag_next_value: 0,
            tag_next_size: 0,
            stack: TagStack::new(),
            finished: false,
        }
    }

    /// Create an IO-backed reader (`pckReadNewIo`).
    #[must_use]
    pub fn new_io(io: &'a mut dyn PackIoRead, buffer_size: usize) -> Self {
        Self {
            source: Source::Io {
                io,
                buf: vec![0u8; buffer_size],
                buf_pos: 0,
                buf_used: 0,
            },
            tag_next_id: 0,
            tag_next_type_map: TypeMap::Unknown,
            tag_next_value: 0,
            tag_next_size: 0,
            stack: TagStack::new(),
            finished: false,
        }
    }

    fn ensure_active(&self) -> Result<()> {
        if self.finished || !self.stack.is_active() {
            return Err(throw_format("pack read has ended"));
        }
        Ok(())
    }

    fn read_tag_next(&mut self) -> Result<bool> {
        debug_assert!(self.tag_next_id == 0);
        self.ensure_active()?;

        // Read tag byte
        self.source.read_buffer(1)?;
        let tag_byte = match &self.source {
            Source::Memory { buf, pos } => buf[*pos],
            Source::Io { buf, buf_pos, .. } => buf[*buf_pos],
        };
        match &mut self.source {
            Source::Memory { pos, .. } => *pos += 1,
            Source::Io { buf_pos, .. } => *buf_pos += 1,
        }

        // Check for container end
        if tag_byte == 0 {
            self.tag_next_id = u32::MAX;
            return Ok(false);
        }

        // Type map from high nibble
        let mut type_map_id = u32::from(tag_byte >> 4);
        if type_map_id == 0xF {
            // Upstream reads the map id as a 64-bit varint then adds 0xF in a 32-bit `unsigned int`,
            // so the addition wraps rather than aborting; an id outside the table then fails the
            // `invalid tag type` check below instead of overflowing.
            type_map_id = (self.source.read_varint()? as u32).wrapping_add(0xF);
        }
        let type_map = TypeMap::from_id(type_map_id)
            .filter(|tm| tm.pack_type().is_some())
            .ok_or_else(|| throw_format("invalid tag type"))?;
        self.tag_next_type_map = type_map;

        // Decode tag nibbles
        if type_map.value_multi_bit() {
            if tag_byte & 0x8 != 0 {
                // Value after tag
                self.tag_next_id = u32::from(tag_byte & 0x3);
                if tag_byte & 0x4 != 0 {
                    self.tag_next_id |= (self.source.read_varint()? as u32) << 2;
                }
                self.tag_next_value = self.source.read_varint()?;
            } else {
                // Value in tag (0 or 1)
                self.tag_next_id = u32::from(tag_byte & 0x1);
                if tag_byte & 0x2 != 0 {
                    self.tag_next_id |= (self.source.read_varint()? as u32) << 1;
                }
                self.tag_next_value = u64::from((tag_byte >> 2) & 0x3);
            }
        } else if type_map.value_single_bit() {
            self.tag_next_id = u32::from(tag_byte & 0x3);
            if tag_byte & 0x4 != 0 {
                self.tag_next_id |= (self.source.read_varint()? as u32) << 2;
            }
            self.tag_next_value = u64::from((tag_byte >> 3) & 0x1);
        } else {
            // Container types
            self.tag_next_id = u32::from(tag_byte & 0x7);
            if tag_byte & 0x8 != 0 {
                self.tag_next_id |= (self.source.read_varint()? as u32) << 3;
            }
            self.tag_next_value = 0;
        }

        // Compute field id
        let id_last = self.stack.top().id_last;
        self.tag_next_id = self.tag_next_id.wrapping_add(id_last + 1);
        if self.tag_next_id <= id_last || self.tag_next_id == u32::MAX {
            return Err(throw_format("invalid field id"));
        }

        // Read size for sized types
        if type_map.has_size() {
            self.tag_next_size = if type_map.value_single_bit() && self.tag_next_value == 0 {
                0
            } else {
                self.source.read_varint()? as usize
            };
        } else {
            self.tag_next_size = 0;
        }

        // EOF check for memory mode. Upstream compares the size against `bufferUsed - bufferPos`
        // (pack.c "A pack read from a buffer cannot have a field larger than the bytes remaining");
        // computing `pos + size` can overflow for a hostile size and let a huge allocation through.
        if self.tag_next_size > 0 {
            if let Source::Memory { buf, pos } = &self.source {
                if self.tag_next_size > buf.len().saturating_sub(*pos) {
                    return Err(throw_format("unexpected EOF"));
                }
            }
        }

        Ok(true)
    }

    fn read_tag(&mut self, id: &mut u32, expected_type_map: TypeMap, is_peek: bool) -> Result<u64> {
        self.ensure_active()?;

        if *id == 0 {
            *id = self.stack.top().id_last + 1;
        } else if *id <= self.stack.top().id_last {
            return Err(throw_format(format!("field {} was already read", *id)));
        }

        loop {
            if self.tag_next_id == 0 && !self.read_tag_next()? {
                break;
            }

            if *id < self.tag_next_id {
                break;
            }

            if *id == self.tag_next_id {
                if !is_peek {
                    if self.tag_next_type_map != expected_type_map {
                        let actual = self
                            .tag_next_type_map
                            .pack_type()
                            .map_or("?", PackType::name);
                        let expected = expected_type_map.pack_type().map_or("?", PackType::name);
                        return Err(throw_format(format!(
                            "field {} is type '{}' but expected '{}'",
                            self.tag_next_id, actual, expected
                        )));
                    }
                    self.stack.top_mut().id_last = self.tag_next_id;
                    self.tag_next_id = 0;
                }
                break;
            }

            // Skip past field
            self.consume_buffer_internal()?;
            self.stack.top_mut().id_last = self.tag_next_id;
            self.tag_next_id = 0;
        }

        Ok(self.tag_next_value)
    }

    fn consume_buffer_internal(&mut self) -> Result<()> {
        while self.tag_next_size > 0 {
            let avail = self.source.read_buffer(self.tag_next_size)?;
            if avail == 0 {
                return Err(throw_format("unexpected EOF"));
            }
            match &mut self.source {
                Source::Memory { pos, .. } => *pos += avail,
                Source::Io { buf_pos, .. } => *buf_pos += avail,
            }
            self.tag_next_size -= avail;
        }
        Ok(())
    }

    fn read_null_internal(&mut self, id: &mut u32) -> Result<bool> {
        self.ensure_active()?;
        self.read_tag(id, TypeMap::Unknown, true)?;
        if *id < self.tag_next_id {
            self.stack.top_mut().id_last = *id;
            return Ok(true);
        }
        Ok(false)
    }

    // -- public read API -------------------------------------------------------

    /// Begin iteration over pack entries.
    ///
    /// Call this before each entry in a container. Returns `true` if there is a next value to read,
    /// or `false` to mark the container's end.
    /// Mirrors `pckReadNext()` (pack.c:676-689).
    pub fn read_next(&mut self) -> Result<bool> {
        self.ensure_active()?;
        if self.tag_next_id != 0 {
            return Ok(self.tag_next_id != u32::MAX);
        }
        self.read_tag_next()
    }

    /// Read the field id of the current tag.
    ///
    /// Mirrors `pckReadId()` (pack.c:663-674).
    pub fn read_id(&self) -> Result<u32> {
        if self.tag_next_id == 0 {
            return Err(throw_format("no pending tag"));
        }
        Ok(self.tag_next_id)
    }

    /// Read the data size of the current tag.
    ///
    /// Mirrors `pckReadSize()` (pack.c:639-644).
    pub fn read_size(&self) -> Result<usize> {
        if self.tag_next_id == 0 {
            return Err(throw_format("no pending tag"));
        }
        Ok(self.tag_next_size)
    }

    /// Read the type map of the current tag.
    ///
    /// Mirrors `pckReadType()` (pack.c:646-660).
    pub fn read_type(&self) -> Result<PackType> {
        self.tag_next_type_map
            .pack_type()
            .ok_or_else(|| throw_format("unknown type"))
    }

    /// Skip the current value (consume its bytes).
    ///
    /// Mirrors `pckRead()` (pack.c:694-706).
    pub fn consume(&mut self) -> Result<()> {
        let mut id = 0;
        self.read_tag(&mut id, TypeMap::Unknown, true)?;
        self.read_tag(&mut id, self.tag_next_type_map, false)?;
        self.consume_buffer_internal()
    }

    /// Read a null value. Returns `true` if the value was null.
    pub fn read_null(&mut self, param: IdParam) -> Result<bool> {
        let mut id = param.id();
        self.read_null_internal(&mut id)
    }

    /// Read a boolean value.
    pub fn read_bool(&mut self, param: ReadParam<bool>) -> Result<bool> {
        let mut id = param.id();
        let default = param.default_value();
        if self.read_null_internal(&mut id)? {
            return Ok(default);
        }
        Ok(self.read_tag(&mut id, TypeMap::Bool, false)? != 0)
    }

    /// Read a 32-bit signed integer (zigzag encoded).
    pub fn read_i32(&mut self, param: ReadParam<i32>) -> Result<i32> {
        let mut id = param.id();
        let default = param.default_value();
        if self.read_null_internal(&mut id)? {
            return Ok(default);
        }
        Ok(unzigzag_i32(
            self.read_tag(&mut id, TypeMap::I32, false)? as u32
        ))
    }

    /// Read a 64-bit signed integer (zigzag encoded).
    pub fn read_i64(&mut self, param: ReadParam<i64>) -> Result<i64> {
        let mut id = param.id();
        let default = param.default_value();
        if self.read_null_internal(&mut id)? {
            return Ok(default);
        }
        Ok(unzigzag_i64(self.read_tag(&mut id, TypeMap::I64, false)?))
    }

    /// Read a 32-bit unsigned integer.
    pub fn read_u32(&mut self, param: ReadParam<u32>) -> Result<u32> {
        let mut id = param.id();
        let default = param.default_value();
        if self.read_null_internal(&mut id)? {
            return Ok(default);
        }
        Ok(self.read_tag(&mut id, TypeMap::U32, false)? as u32)
    }

    /// Read a 64-bit unsigned integer.
    pub fn read_u64(&mut self, param: ReadParam<u64>) -> Result<u64> {
        let mut id = param.id();
        let default = param.default_value();
        if self.read_null_internal(&mut id)? {
            return Ok(default);
        }
        self.read_tag(&mut id, TypeMap::U64, false)
    }

    /// Read a string identifier (strId).
    pub fn read_str_id(&mut self, param: ReadParam<u64>) -> Result<u64> {
        let mut id = param.id();
        let default = param.default_value();
        if self.read_null_internal(&mut id)? {
            return Ok(default);
        }
        self.read_tag(&mut id, TypeMap::StrId, false)
    }

    /// Read a mode value (unsigned integer with mode semantics).
    pub fn read_mode(&mut self, param: ReadParam<u32>) -> Result<u32> {
        let mut id = param.id();
        let default = param.default_value();
        if self.read_null_internal(&mut id)? {
            return Ok(default);
        }
        Ok(self.read_tag(&mut id, TypeMap::Mode, false)? as u32)
    }

    /// Read a time value (zigzag encoded i64).
    pub fn read_time(&mut self, param: ReadParam<i64>) -> Result<i64> {
        let mut id = param.id();
        let default = param.default_value();
        if self.read_null_internal(&mut id)? {
            return Ok(default);
        }
        Ok(unzigzag_i64(self.read_tag(
            &mut id,
            TypeMap::Time,
            false,
        )?))
    }

    /// Read a string value. Returns `None` for null, `Some(bytes)` otherwise.
    pub fn read_str(&mut self, param: IdParam) -> Result<Option<Vec<u8>>> {
        let mut id = param.id();
        if self.read_null_internal(&mut id)? {
            return Ok(None);
        }
        if self.read_tag(&mut id, TypeMap::Str, false)? == 0 {
            return Ok(Some(Vec::new()));
        }
        Ok(Some(self.source.read_bytes(self.tag_next_size)?))
    }

    /// Read a binary value. Returns `None` for null, `Some(bytes)` otherwise.
    pub fn read_bin(&mut self, param: IdParam) -> Result<Option<Vec<u8>>> {
        let mut id = param.id();
        if self.read_null_internal(&mut id)? {
            return Ok(None);
        }
        let size = if self.read_tag(&mut id, TypeMap::Bin, false)? == 0 {
            0
        } else {
            self.tag_next_size
        };
        Ok(Some(self.source.read_bytes(size)?))
    }

    /// Read a nested pack. Returns `None` for null, `Some(raw_bytes)` otherwise.
    pub fn read_pack(&mut self, param: IdParam) -> Result<Option<Vec<u8>>> {
        let mut id = param.id();
        if self.read_null_internal(&mut id)? {
            return Ok(None);
        }
        self.read_tag(&mut id, TypeMap::Pack, false)?;
        Ok(Some(self.source.read_bytes(self.tag_next_size)?))
    }

    /// Read a nested pack as a sub-reader. Requires memory-backed source.
    pub fn read_pack_read_const(&mut self, param: IdParam) -> Result<Option<PackRead<'a>>> {
        let mut id = param.id();
        if self.read_null_internal(&mut id)? {
            return Ok(None);
        }
        self.read_tag(&mut id, TypeMap::Pack, false)?;

        // A pack holds at least its end tag, so a zero-size pack is invalid (upstream
        // pckReadPackReadConst `CHECK(FormatError, tagNextSize > 0, "invalid pack size")`).
        if self.tag_next_size == 0 {
            return Err(throw_format("invalid pack size"));
        }

        // Only works with memory-backed readers
        let sub = match &mut self.source {
            Source::Memory { buf, pos } => {
                let start = *pos;
                // `read_tag_next` already bounded the size by the bytes remaining, but compute the
                // end without the `start + size` overflow a hostile size could otherwise cause.
                let end = start
                    .checked_add(self.tag_next_size)
                    .filter(|end| *end <= buf.len())
                    .ok_or_else(|| throw_format("unexpected EOF"))?;
                *pos = end;
                self.tag_next_size = 0;
                &buf[start..end]
            }
            Source::Io { .. } => {
                return Err(throw_format(
                    "const pack read requires memory-backed reader",
                ));
            }
        };

        Ok(Some(PackRead::new(sub)))
    }

    /// Begin reading an array container.
    pub fn read_array_begin(&mut self, param: IdParam) -> Result<()> {
        let mut id = param.id();
        self.read_tag(&mut id, TypeMap::Array, false)?;
        self.stack.push(Container::array());
        Ok(())
    }

    /// End reading an array container.
    pub fn read_array_end(&mut self) -> Result<()> {
        self.ensure_active()?;
        self.stack.pop_check(TypeMap::Array)?;

        // Verify end of array
        let mut id = u32::MAX - 1;
        self.read_tag(&mut id, TypeMap::Unknown, true)?;
        self.stack.pop();
        // Reset to continue reading
        if self.stack.is_active() {
            self.tag_next_id = 0;
        }
        Ok(())
    }

    /// Begin reading an object container.
    pub fn read_obj_begin(&mut self, param: IdParam) -> Result<()> {
        let mut id = param.id();
        self.read_tag(&mut id, TypeMap::Obj, false)?;
        self.stack.push(Container::obj());
        Ok(())
    }

    /// End reading an object container.
    pub fn read_obj_end(&mut self) -> Result<()> {
        self.ensure_active()?;
        self.stack.pop_check(TypeMap::Obj)?;

        let mut id = u32::MAX - 1;
        self.read_tag(&mut id, TypeMap::Unknown, true)?;
        self.stack.pop();
        // Reset to continue reading
        if self.stack.is_active() {
            self.tag_next_id = 0;
        }
        Ok(())
    }

    /// End reading the top-level pack.
    pub fn read_end(&mut self) -> Result<()> {
        self.ensure_active()?;
        if self.stack.depth() != 1 {
            return Err(throw_format("invalid pack end read in container"));
        }
        // Verify we're at pack end
        let mut id = u32::MAX - 1;
        self.read_tag(&mut id, TypeMap::Unknown, true)?;
        self.finished = true;
        self.stack.clear();
        Ok(())
    }

    /// Direct varint read for tests (`pckReadU64Internal`).
    pub fn read_u64_internal(&mut self) -> Result<u64> {
        self.source.read_varint()
    }

    /// Read buffer for tests (`pckReadBuffer`).
    pub fn read_buffer_for_test(&mut self, size: usize) -> Result<usize> {
        self.source.read_buffer(size)
    }
}
