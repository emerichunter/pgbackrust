//! Core IO behavior, ported from upstream `test/src/module/common/io/ioTest.c`.
//!
//! Scope: everything in `ioTest.c` that exercises `read.c`, `write.c`, `io.c`,
//! `bufferRead.c`, `bufferWrite.c`, `limitRead.c`, `fdRead.c`, `fdWrite.c` and `fd.c`.
//! Filter/filter-group cases belong to round 5 and are deliberately not ported.
//!
//! See the crate docs for the tracked gaps; the two that shape assertions here are the
//! ` (os error n)` suffix that `crate_error` appends when strerror text is rendered, and the
//! unimplemented `poll()` timeouts on fd drivers.

use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::MutexGuard;

use crate_io::buffer_read::BufferRead;
use crate_io::buffer_write::BufferWrite;
use crate_io::fd_read::file_read_open;
use crate_io::fd_write::{file_write_open, io_fd_write_one_str};
use crate_io::io::{
    OpenFlags, io_buffer_size, io_buffer_size_set, io_copy, io_read_buf, io_read_drain,
    io_timeout_ms, io_timeout_ms_set,
};
use crate_io::limit_read::LimitRead;
use crate_io::read::IoReadDriver;
use crate_io::write::IoWriteDriver;
use crate_io::*;

/// `ioBufferSize`, `ioTimeoutMs` and the temp dir are process globals, so the in-memory
/// tests that touch them are serialized through this lock (parallelism across binaries is
/// unaffected).
///
/// A `#[should_panic]` test panics while holding the guard, which poisons the mutex; the
/// guard is still released during unwind, so the next caller recovers the lock (the poison
/// only records the panic, it does not hold the mutex).
fn lock() -> MutexGuard<'static, ()> {
    static GLOBAL_LOCK: Mutex<()> = Mutex::new(());
    GLOBAL_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Assert an error result has name `name` and exactly message `message` (upstream
/// `TEST_ERROR` for errors with no system text).
fn assert_err(result: crate_io::Result<()>, name: &str, message: &str) {
    match result {
        Err(error) => {
            assert_eq!(error.name(), name, "unexpected error name");
            assert_eq!(error.message(), message, "unexpected error message");
        }
        Ok(_) => panic!("expected error {name} '{message}'"),
    }
}

/// Assert an error result has name `name` and message starting with `prefix` (upstream
/// `TEST_ERROR` where the C test checks a substring or a system error is embedded).
fn assert_err_prefix(result: crate_io::Result<()>, name: &str, prefix: &str) {
    match result {
        Err(error) => {
            assert_eq!(error.name(), name, "unexpected error name");
            assert!(
                error.message().starts_with(prefix),
                "message '{}' does not start with '{prefix}'",
                error.message()
            );
        }
        Ok(_) => panic!("expected error {name} starting '{prefix}'"),
    }
}

/// A driver that opens unless named "998" and appends `Z` on every read, upstream
/// `testIoReadOpen`/`testIoRead`.
#[derive(Debug)]
struct TestReadDriver {
    name: &'static str,
    open_called: bool,
    close_called: bool,
}

impl TestReadDriver {
    fn new(name: &'static str) -> Self {
        Self {
            name,
            open_called: false,
            close_called: false,
        }
    }
}

impl IoReadDriver for TestReadDriver {
    fn open(&mut self) -> crate_io::Result<bool> {
        self.open_called = true;
        Ok(self.name != "998")
    }

    fn read(&mut self, buffer: &mut Buffer, _block: bool) -> crate_io::Result<usize> {
        let _ = buffer.append(b"Z");
        Ok(1)
    }

    fn close(&mut self) -> crate_io::Result<()> {
        self.close_called = true;
        Ok(())
    }
}

/// A driver recording the writes and open/close calls, upstream `testIoWrite*`.
#[derive(Debug)]
struct TestWriteDriver {
    open_called: bool,
    close_called: bool,
    writes: Vec<Buffer>,
}

impl TestWriteDriver {
    fn new() -> Self {
        Self {
            open_called: false,
            close_called: false,
            writes: Vec::new(),
        }
    }
}

impl IoWriteDriver for TestWriteDriver {
    fn open(&mut self) -> crate_io::Result<()> {
        self.open_called = true;
        Ok(())
    }

    // Upstream testIoWrite asserts the written bytes are exactly "ABC".
    fn write(&mut self, buffer: &Buffer) -> crate_io::Result<()> {
        assert_eq!(buffer.bytes(), b"ABC", "driver received unexpected bytes");
        self.writes.push(buffer.clone());
        Ok(())
    }

    fn close(&mut self) -> crate_io::Result<()> {
        self.close_called = true;
        Ok(())
    }
}

/// A write driver that appends to a sink, with a seek that appends "SEEK" (upstream
/// `testBufferWriteSeek`).
#[derive(Debug)]
struct SeekWriteDriver<'a> {
    sink: &'a mut Buffer,
}

impl IoWriteDriver for SeekWriteDriver<'_> {
    fn write(&mut self, buffer: &Buffer) -> crate_io::Result<()> {
        let _ = self.sink.append(buffer.bytes());
        Ok(())
    }

    fn seek(&mut self, _position: u64) -> crate_io::Result<()> {
        let _ = self.sink.append(b"SEEK");
        Ok(())
    }
}

/// A throwaway directory per test, cleaned up on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("pgbackrust_crate_io_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// *****************************************************************************************************************************
// ioBufferSize()/ioBufferSizeSet() and ioTimeoutMs()/ioTimeoutMsSet() (ioTest.c "ioBufferSize()/ioBufferSizeSet() and
// ioTimeoutMs()/ioTimeoutMsSet()")
// *****************************************************************************************************************************
#[test]
fn io_globals_defaults_and_setters() {
    let _guard = lock();

    // The process may or may not have been touched by another test in this binary, so reset to
    // the documented defaults first, then verify the getters and setters like upstream.
    io_buffer_size_set(65536);
    io_timeout_ms_set(60000);

    assert_eq!(io_buffer_size(), 65536, "check initial buffer size");
    io_buffer_size_set(16384);
    assert_eq!(io_buffer_size(), 16384, "check buffer size");

    assert_eq!(io_timeout_ms(), 60000, "check initial timeout ms");
    io_timeout_ms_set(77777);
    assert_eq!(io_timeout_ms(), 77777, "check timeout ms");
}

#[test]
#[should_panic(expected = "timeout must be greater than zero")]
fn io_timeout_ms_set_zero_panics() {
    let _guard = lock();
    io_timeout_ms_set(0);
}

// *****************************************************************************************************************************
// IoRead interface round trip (ioTest.c "IoRead, IoBufferRead, ...")
// *****************************************************************************************************************************
#[test]
fn io_read_generic_driver() {
    let _guard = lock();

    // Upstream: a driver open that chooses not to open returns false.
    let mut read = Read::new(TestReadDriver::new("998"));
    assert!(!read.open().unwrap(), "open io object");
    assert!(read.driver().open_called);

    // Upstream: driver "999" opens, read defaults to ready, read appends bytes until the
    // buffer is full, and close is called.
    read = Read::new(TestReadDriver::new("999"));
    assert!(read.open().unwrap(), "open io object");
    assert!(read.ready(false).unwrap(), "read defaults to ready");
    assert_eq!(read.fd(), None, "    fd invalid");

    let mut buffer = Buffer::new(2);
    assert_eq!(read.read(&mut buffer).unwrap(), 2, "    read 2 bytes");
    assert_eq!(buffer.bytes(), b"ZZ", "    check read");
    assert!(!read.eof(), "    no eof");

    read.close().unwrap();
    assert!(read.driver().close_called, "    check io object closed");
}

// *****************************************************************************************************************************
// ioCopy, ioReadBuf and ioReadDrain (ioTest.c "ioCopyP()", "ioCopyP() with limit", "read into buffer", "drain read io")
// *****************************************************************************************************************************
#[test]
fn io_copy_and_io_read_buf() {
    let _guard = lock();
    io_buffer_size_set(4);

    // ioCopyP(): copy a whole buffer.
    let buffer_read_source = Buffer::from_bytes(b"a test string");
    let mut buffer_read = BufferRead::new_open(&buffer_read_source).unwrap();
    let mut dest = Buffer::new(0);
    let mut buffer_write = BufferWrite::new_open(&mut dest).unwrap();

    io_copy(&mut buffer_read, &mut buffer_write, None).unwrap();
    buffer_write.close().unwrap();
    assert_eq!(dest.bytes(), b"a test string", "check buffer");

    // ioCopyP() with limit: copies fewer bytes than the whole source.
    let buffer_read_source = Buffer::from_bytes(b"a test string");
    let mut buffer_read = BufferRead::new_open(&buffer_read_source).unwrap();
    let mut dest = Buffer::new(0);
    let mut buffer_write = BufferWrite::new_open(&mut dest).unwrap();

    io_copy(&mut buffer_read, &mut buffer_write, Some(6)).unwrap();
    buffer_write.close().unwrap();
    assert_eq!(dest.bytes(), b"a test", "check buffer");
}

#[test]
fn test_io_read_buf() {
    let _guard = lock();
    io_buffer_size_set(8);

    let buffer_read_source = Buffer::from_bytes(b"a test string");

    let mut buffer_read = BufferRead::new_open(&buffer_read_source).unwrap();
    let result = io_read_buf(&mut buffer_read).unwrap();
    assert_eq!(result.bytes(), b"a test string", "read into buffer");
}

#[test]
fn test_io_read_drain() {
    let _guard = lock();
    io_buffer_size_set(8);

    // Drain a real buffer read. `read_object` leaves the object unopened so `io_read_drain`
    // (which opens) can exercise the open path.
    let buffer_read_source = Buffer::from_bytes(b"a better test string");
    let mut buffer_read = BufferRead::read_object(&buffer_read_source);
    assert!(io_read_drain(&mut buffer_read).unwrap(), "drain read io");

    // Cannot open: the driver refuses to open, drain reports false and reads nothing.
    let mut read = Read::new(TestReadDriver::new("998"));
    assert!(!io_read_drain(&mut read).unwrap(), "cannot open");
}

// *****************************************************************************************************************************
// ioWrite interface round trip and seek (ioTest.c "IoWrite, ..." and "seek")
// *****************************************************************************************************************************
#[test]
fn io_write_generic_driver() {
    let _guard = lock();
    io_buffer_size_set(3);

    let mut write = Write::new(TestWriteDriver::new());
    write.open().unwrap();
    assert!(write.ready(false).unwrap(), "write defaults to ready");
    assert!(write.driver().open_called, "    check io object open");

    write.write_str("ABC").unwrap();
    write.close().unwrap();
    assert!(write.driver().close_called, "    check io object closed");
    assert_eq!(write.driver().writes.len(), 1, "    driver wrote once");
}

#[test]
fn io_write_seek() {
    let _guard = lock();
    io_buffer_size_set(3);

    let mut sink = Buffer::new(0);
    let mut write = Write::new_open(SeekWriteDriver { sink: &mut sink }).unwrap();

    write.write(&Buffer::from_bytes(b"XXX")).unwrap();
    write.seek(3).unwrap(); // no-op: already at position 3
    write.seek(4).unwrap(); // flush and seek
    write.write(&Buffer::from_bytes(b"XXX")).unwrap();
    write.close().unwrap();

    assert_eq!(sink.bytes(), b"XXXSEEKXXX", "check buffer");
}

// *****************************************************************************************************************************
// ioReadVarIntU64() and ioWriteVarIntU64() (ioTest.c "ioWriteVarIntU64()" through "error on too many bytes")
// *****************************************************************************************************************************
#[test]
fn io_var_int() {
    let _guard = lock();
    io_buffer_size_set(3);

    // Write two varints into a 32-byte buffer.
    let mut buffer = Buffer::new(32);
    {
        let mut write = BufferWrite::new_open(&mut buffer).unwrap();
        write.write_var_int_u64(7777777).unwrap();
        write.write_var_int_u64(0).unwrap();
        write.close().unwrap();
    }

    // Read them back.
    {
        let mut read = BufferRead::new_open(&buffer).unwrap();
        assert_eq!(read.read_var_int_u64().unwrap(), 7777777, "read varint");
        assert_eq!(read.read_var_int_u64().unwrap(), 0, "read varint");
    }

    // Truncated varint: a single byte with the continuation bit set.
    let mut buffer = Buffer::new(32);
    let _ = buffer.append(&[0xFF]);
    let mut read = BufferRead::new_open(&buffer).unwrap();
    assert_err(
        read.read_var_int_u64().map(|_| ()),
        "file-read",
        "unexpected eof",
    );

    // Too many bytes: the whole buffer is continuation bytes.
    let mut buffer = Buffer::new(32);
    let _ = buffer.append(&[0xFF; 32]);
    let mut read = BufferRead::new_open(&buffer).unwrap();
    assert_err(
        read.read_var_int_u64().map(|_| ()),
        "format",
        "unterminated base-128 integer",
    );
}

// *****************************************************************************************************************************
// IoRead/IoWrite state contract (upstream debug ASSERTS)
// *****************************************************************************************************************************
#[test]
#[should_panic(expected = "assertion 'opened && !closed' failed")]
fn io_read_after_close_panics() {
    let _guard = lock();
    let read_source = Buffer::from_bytes(b"abc");
    let mut read = BufferRead::new_open(&read_source).unwrap();
    read.close().unwrap();
    let mut buffer = Buffer::new(3);
    let _ = read.read(&mut buffer);
}

#[test]
#[should_panic(expected = "assertion 'opened && !closed' failed")]
fn io_write_after_close_panics() {
    let _guard = lock();
    let mut sink = Buffer::new(0);
    let mut write = BufferWrite::new_open(&mut sink).unwrap();
    write.close().unwrap();
    let _ = write.write(&Buffer::from_bytes(b"abc"));
}

#[test]
#[should_panic(expected = "assertion 'opened && !closed' failed")]
fn io_read_unopened_panics() {
    let _guard = lock();
    let source = Buffer::from_bytes(b"abc");
    let mut read = BufferRead::read_object(&source);
    let mut buffer = Buffer::new(3);
    let _ = read.read(&mut buffer);
}

#[test]
#[should_panic(expected = "assertion 'opened && !closed' failed")]
fn io_write_unopened_panics() {
    let _guard = lock();
    let mut sink = Buffer::new(0);
    let mut write = BufferWrite::write_object(&mut sink);
    let _ = write.flush();
}

#[test]
#[should_panic(expected = "assertion 'opened && !closed' failed")]
fn io_read_double_open_panics() {
    let _guard = lock();
    let source = Buffer::from_bytes(b"abc");
    // `read_object` returns the unopened object; the first open succeeds and the second must
    // panic (upstream `ASSERT(this->pub.opened && !this->pub.closed)` in ioReadOpen()).
    let mut read = BufferRead::read_object(&source);
    read.open().unwrap();
    let _ = read.open();
}

// *****************************************************************************************************************************
// IoBufferRead basic behavior (ioTest.c first buffer read block, "read flush bytes", "read flush bytes and error")
// *****************************************************************************************************************************
#[test]
fn buffer_read_basic() {
    let _guard = lock();
    io_buffer_size_set(2);

    // Empty source: reads return 0 bytes, eof flips after the read (exactly like upstream:
    // the driver only reports eof once a read has consumed all of the source).
    let read_source = Buffer::new(0);
    let mut read = BufferRead::new_open(&read_source).unwrap();
    let mut buffer = Buffer::new(2);
    assert_eq!(read.read(&mut buffer).unwrap(), 0, "    read 0 bytes");
    assert_eq!(read.flush(false).unwrap(), 0, "    flush 0 bytes");
    assert!(read.eof(), "    now eof");

    // Flush drains the whole source.
    io_buffer_size_set(1);
    let source = Buffer::from_bytes(b"123");
    let mut read = BufferRead::new_open(&source).unwrap();
    assert!(!read.eof(), "    not eof");
    assert_eq!(read.flush(false).unwrap(), 3, "    flush 3 bytes");
    assert!(read.eof(), "    now eof");

    // Flush with bytes and error requested.
    let source = Buffer::from_bytes(b"123");
    let mut read = BufferRead::new_open(&source).unwrap();
    assert!(!read.eof(), "    not eof");
    assert_err(
        read.flush(true).map(|_| ()),
        "file-read",
        "expected EOF but flushed 3 byte(s)",
    );
    assert!(read.eof(), "    now eof");
}

#[test]
fn buffer_read_zero_results() {
    let _guard = lock();
    io_buffer_size_set(2);

    // A read into a full buffer transfers nothing and returns 0 (ioTest.c "read 0 bytes (full buffer)").
    let source = Buffer::from_bytes(b"123");
    let mut read = BufferRead::new_open(&source).unwrap();

    let mut buffer = Buffer::new(2);
    assert_eq!(read.read(&mut buffer).unwrap(), 2, "    read 2 bytes");
    assert_eq!(buffer.bytes(), b"12", "    check read");
    assert_eq!(
        read.read(&mut buffer).unwrap(),
        0,
        "    read 0 bytes (full buffer)"
    );

    // After eof reads keep returning 0.
    buffer.set_used(0);
    assert_eq!(read.read(&mut buffer).unwrap(), 1, "    read 1 byte");
    assert_eq!(buffer.bytes(), b"3", "    check read");
    assert_eq!(read.read(&mut buffer).unwrap(), 0, "    read 0 bytes (eof)");
    assert_eq!(
        read.read(&mut buffer).unwrap(),
        0,
        "    read 0 bytes (eof again)"
    );
}

// *****************************************************************************************************************************
// EOF and partial-read behavior at 0, 1, buffer-size and buffer-size+1 bytes
// *****************************************************************************************************************************
#[test]
fn read_boundary_lengths() {
    let _guard = lock();
    io_buffer_size_set(4);

    for source_len in [0usize, 1, 4, 5] {
        let source = Buffer::from_bytes(&vec![b'x'; source_len]);

        let mut read = BufferRead::new_open(&source).unwrap();
        let mut out = Buffer::new(4);

        let mut total = 0;
        loop {
            let read_bytes = read.read(&mut out).unwrap();
            total += read_bytes;
            if read_bytes == 0 {
                break;
            }
            out.set_used(0);
        }

        assert_eq!(total, source_len, "source length {source_len} fully read");
        assert!(read.eof(), "source length {source_len} eof set");
    }
}

#[test]
fn read_partial_into_small_buffer() {
    let _guard = lock();
    io_buffer_size_set(4);

    // A 5-byte source read through a 2-byte buffer: 2 + 2 + 1, EOF after the last byte.
    let source = Buffer::from_bytes(b"abcde");
    let mut read = BufferRead::new_open(&source).unwrap();

    let mut out = Buffer::new(2);
    assert_eq!(read.read(&mut out).unwrap(), 2);
    assert_eq!(out.bytes(), b"ab");
    out.set_used(0);
    assert_eq!(read.read(&mut out).unwrap(), 2);
    assert_eq!(out.bytes(), b"cd");
    out.set_used(0);
    assert_eq!(read.read(&mut out).unwrap(), 1);
    assert_eq!(out.bytes(), b"e");
    assert!(read.eof());
    out.set_used(0);
    assert_eq!(read.read(&mut out).unwrap(), 0);
}

// *****************************************************************************************************************************
// Line reading: ioTest.c "Mixed line and buffer read", "Error if buffer is full and there is no linefeed",
// "Read line without eof"
// *****************************************************************************************************************************
#[test]
fn io_read_line_mixed() {
    let _guard = lock();
    io_buffer_size_set(5);

    let source = Buffer::from_bytes(b"AAAAAA123\n1234\n\n12\nBDDDEFF");
    let mut read = BufferRead::new_open(&source).unwrap();
    let mut buffer = Buffer::new(6);

    // Start with a small read.
    assert_eq!(read.read_small(&mut buffer).unwrap(), 6, "read buffer");
    assert_eq!(buffer.bytes(), b"AAAAAA", "    check buffer");
    buffer.set_used(3);
    buffer.shrink(3);

    // Line reads of various lengths.
    assert_eq!(read.read_line(false).unwrap(), "123", "read line");
    assert_eq!(read.read_line(false).unwrap(), "1234", "read line");
    assert_eq!(read.read_line(false).unwrap(), "", "read line");
    assert_eq!(read.read_line(false).unwrap(), "12", "read line");

    // Read what was left in the line buffer.
    assert_eq!(read.read(&mut buffer).unwrap(), 0, "read buffer"); // full buffer
    buffer.set_used(2);
    assert_eq!(read.read_small(&mut buffer).unwrap(), 1, "read buffer");
    assert_eq!(buffer.bytes(), b"AAB", "    check buffer");
    buffer.set_used(0);

    // Now a full buffer read from the input.
    assert_eq!(read.read_small(&mut buffer).unwrap(), 3, "read buffer");
    assert_eq!(buffer.bytes(), b"DDD", "    check buffer");

    // Read line does not work without a linefeed.
    assert_err(
        read.read_line(false).map(|_| ()),
        "file-read",
        "unexpected eof while reading line",
    );

    // But those bytes can be picked up by a buffer read.
    buffer = Buffer::new(2);
    assert_eq!(read.read(&mut buffer).unwrap(), 2, "read buffer");
    assert_eq!(buffer.bytes(), b"EF", "    check buffer");

    buffer = Buffer::new(1);
    assert_eq!(read.read(&mut buffer).unwrap(), 1, "read buffer");
    assert_eq!(buffer.bytes(), b"F", "    check buffer");

    // Nothing left to read.
    assert_err(
        read.read_line(false).map(|_| ()),
        "file-read",
        "unexpected eof while reading line",
    );
    assert_eq!(read.read(&mut buffer).unwrap(), 0, "read buffer");
    assert_eq!(
        read.read_small(&mut Buffer::new(55)).unwrap(),
        0,
        "read buffer"
    );
}

#[test]
fn io_read_line_full_buffer_and_allow_eof() {
    let _guard = lock();
    io_buffer_size_set(10);

    // Error if the buffer is full and there is no linefeed.
    let source = Buffer::from_bytes(b"0123456789");
    let mut read = BufferRead::new_open(&source).unwrap();
    assert_err(
        read.read_line(false).map(|_| ()),
        "file-read",
        "unable to find line in 10 byte buffer",
    );

    // Read line without eof (allow_eof returns the final unterminated line).
    let source = Buffer::from_bytes(b"1234");
    let mut read = BufferRead::new_open(&source).unwrap();
    assert_eq!(
        read.read_line(true).unwrap(),
        "1234",
        "read line without eof"
    );
}

#[test]
fn io_read_line_cases() {
    let _guard = lock();
    io_buffer_size_set(8);

    // Empty line.
    let read_source = Buffer::from_bytes(b"\n");
    let mut read = BufferRead::new_open(&read_source).unwrap();
    assert_eq!(read.read_line(false).unwrap(), "", "empty line");

    // Multiple empty lines and a trailing unterminated final line.
    let read_source = Buffer::from_bytes(b"\n\nabc");
    let mut read = BufferRead::new_open(&read_source).unwrap();
    assert_eq!(read.read_line(false).unwrap(), "");
    assert_eq!(read.read_line(false).unwrap(), "");
    assert_eq!(
        read.read_line(true).unwrap(),
        "abc",
        "final line without trailing newline"
    );

    // Long line that leaves room for the newline.
    let read_source = Buffer::from_bytes(b"0123456\nxyz");
    let mut read = BufferRead::new_open(&read_source).unwrap();
    assert_eq!(
        read.read_line(false).unwrap(),
        "0123456",
        "long line fits in buffer"
    );
    // The final line has no trailing newline; `allow_eof = false` throws (upstream
    // `ioReadLine(): "unexpected eof while reading line"`), `allow_eof = true` returns it.
    assert_err(
        read.read_line(false).map(|_| ()),
        "file-read",
        "unexpected eof while reading line",
    );
    let mut read = BufferRead::new_open(&read_source).unwrap();
    assert_eq!(read.read_line(false).unwrap(), "0123456");
    assert_eq!(
        read.read_line(true).unwrap(),
        "xyz",
        "unterminated final line via allow_eof"
    );

    // A long line longer than the buffer throws.
    let read_source = Buffer::from_bytes(b"0123456789\n");
    let mut read = BufferRead::new_open(&read_source).unwrap();
    assert_err(
        read.read_line(false).map(|_| ()),
        "file-read",
        "unable to find line in 8 byte buffer",
    );
}

// *****************************************************************************************************************************
// IoLimitRead (ioTest.c "IoLimitRead" / "read limit")
// *****************************************************************************************************************************
#[test]
fn io_limit_read() {
    let _guard = lock();
    io_buffer_size_set(2);

    // Upstream: limit 5 over "ABCDEF" yields AB, CD, E, then the driver is at EOF.
    let source = Buffer::from_bytes(b"ABCDEF");
    let inner = BufferRead::new_open(&source).unwrap();
    // `LimitRead::new_open` already opens the outer object, so no extra `open()` (upstream
    // `ioLimitReadNew(...)` + `ioReadOpen(...)`).
    let mut read = LimitRead::new_open(inner, 5).unwrap();

    let mut output = Buffer::new(2);
    assert_eq!(read.read(&mut output).unwrap(), 2, "read");
    assert_eq!(output.bytes(), b"AB", "check");
    output.set_used(0);
    assert_eq!(read.read(&mut output).unwrap(), 2, "read");
    assert_eq!(output.bytes(), b"CD", "check");
    output.set_used(0);
    assert_eq!(read.read(&mut output).unwrap(), 1, "read");
    assert_eq!(output.bytes(), b"E", "check");
    // The limit-reader eof is "limit reached", not "inner source drained".
    assert!(read.eof(), "eof after limit reached");
}

#[test]
fn io_limit_read_boundaries() {
    let _guard = lock();
    io_buffer_size_set(4);

    // Limit exactly the source length.
    let source = Buffer::from_bytes(b"ABC");
    let inner = BufferRead::new_open(&source).unwrap();
    let mut read = LimitRead::new_open(inner, 3).unwrap();
    let mut out = Buffer::new(2);
    assert_eq!(read.read(&mut out).unwrap(), 2);
    assert!(!read.eof());
    out.set_used(0);
    assert_eq!(read.read(&mut out).unwrap(), 1);
    assert_eq!(out.bytes(), b"C");
    assert!(read.eof());
    out.set_used(0);
    assert_eq!(read.read(&mut out).unwrap(), 0, "no bytes past the limit");

    // Limit zero: the driver is at EOF but `eof()` is not pinned until the first read
    // (upstream only computes `eofAll` inside `ioReadInternal()`), reads return 0.
    let source = Buffer::from_bytes(b"ABC");
    let inner = BufferRead::new_open(&source).unwrap();
    let mut read = LimitRead::new_open(inner, 0).unwrap();
    let mut out = Buffer::new(2);
    assert!(!read.eof(), "eof is not pinned until a read happens");
    assert_eq!(read.read(&mut out).unwrap(), 0);
    assert!(read.eof(), "eof pinned after the read");

    // Limit larger than the source: all bytes, then EOF (limit reached).
    let source = Buffer::from_bytes(b"ABC");
    let inner = BufferRead::new_open(&source).unwrap();
    let mut read = LimitRead::new_open(inner, 5).unwrap();
    let mut out = Buffer::new(2);
    assert_eq!(read.read(&mut out).unwrap(), 2);
    out.set_used(0);
    assert_eq!(read.read(&mut out).unwrap(), 1);
    assert!(read.eof());
    out.set_used(0);
    assert_eq!(read.read(&mut out).unwrap(), 0);
}

// *****************************************************************************************************************************
// IoFdRead / IoFdWrite over real files (ioTest.c "IoFdRead, IoFdWrite, and ioFdWriteOneStr")
// *****************************************************************************************************************************
#[test]
fn fd_file_round_trip() {
    let _guard = lock();
    io_buffer_size_set(16);
    let dir = TempDir::new("round_trip");
    let path = dir.path().join("test.txt");

    let mut write =
        file_write_open(&path, "write test".to_string(), OpenFlags::NONE, 1000).unwrap();
    assert!(write.ready(false).unwrap(), "write is ready");
    assert!(write.fd().is_some(), "check write fd");

    write.write_str_line("test string 1").unwrap();
    write.flush().unwrap();
    write.flush().unwrap();
    write.write(&Buffer::from_bytes(b"12345678")).unwrap();
    write.close().unwrap();

    let mut read = file_read_open(&path, "read test".to_string(), OpenFlags::NONE, 1000).unwrap();
    assert!(read.fd().is_some(), "check fd");
    assert_eq!(
        read.read_line(false).unwrap(),
        "test string 1",
        "read test string"
    );

    let mut buffer = Buffer::new(16);
    assert_eq!(read.read(&mut buffer).unwrap(), 8, "read buffer");
    assert_eq!(buffer.bytes(), b"12345678", "check buffer");

    buffer.set_used(0);
    assert_eq!(read.read(&mut buffer).unwrap(), 0, "read buffer at eof");
    assert_eq!(
        read.read(&mut buffer).unwrap(),
        0,
        "read buffer at eof again"
    );
    assert!(read.eof(), "eof");
    read.close().unwrap();
}

#[test]
fn fd_file_errors() {
    let _guard = lock();
    let dir = TempDir::new("errors");
    let missing = dir.path().join("missing.txt");

    // Missing file (read).
    assert_err_prefix(
        file_read_open(&missing, "missing".to_string(), OpenFlags::NONE, 1000).map(|_| ()),
        "file-open",
        "unable to open file",
    );
    // Write-open to a missing file CREATES it (upstream `open(O_CREAT | O_TRUNC | O_WRONLY)`),
    // so the missing-file error for writes uses a nonexistent directory (ENOENT on open).
    let no_dir = dir.path().join("no-such-dir").join("missing.txt");
    assert_err_prefix(
        file_write_open(&no_dir, "missing".to_string(), OpenFlags::NONE, 1000).map(|_| ()),
        "file-open",
        "unable to open file",
    );
    // ...and a write-open to a missing file succeeds and creates it.
    let created = dir.path().join("created.txt");
    file_write_open(&created, "created".to_string(), OpenFlags::NONE, 1000).unwrap();
    assert!(created.exists(), "write-open creates the file");

    // O_DIRECT is present on the API but rejected (tracked gap).
    let path = dir.path().join("present.txt");
    fs::write(&path, b"x").unwrap();
    assert_err_prefix(
        file_read_open(&path, "direct".to_string(), OpenFlags::O_DIRECT, 1000).map(|_| ()),
        "file-open",
        "O_DIRECT is not supported",
    );
    assert_err_prefix(
        file_write_open(&path, "direct".to_string(), OpenFlags::O_DIRECT, 1000).map(|_| ()),
        "file-open",
        "O_DIRECT is not supported",
    );

    // ioFdWriteOneStr on a descriptor that cannot be written to: EBADF on a read-only file.
    // Upstream uses a closed fd with the same result; the std-only port uses a write that
    // fails. Message is "unable to write to fd" plus the system error text.
    let ro = fs::File::open(&path).unwrap();
    assert_err_prefix(
        io_fd_write_one_str(&mut &ro, "test"),
        "file-write",
        "unable to write to fd",
    );
}
