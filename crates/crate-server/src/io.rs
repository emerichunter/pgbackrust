//! IO adapters the server and ping commands need over `crate-io` sessions.
//!
//! `crate-io` sessions expose read and write as borrowed `&mut dyn IoRead`/`&mut dyn IoWrite`
//! (upstream `ioSessionIoReadP()`/`ioSessionIoWrite()`), while the protocol client and server own
//! their IO. [`SessionRead`]/[`SessionWrite`] forward the whole `IoRead`/`IoWrite` surface to the
//! session, so line and pack reads run against the session's own buffers rather than a nested
//! reader (a nested reader would block in `read_small`). For the server child,
//! [`StreamReadDriver`]/[`StreamWriteDriver`] own a cloned connected stream so the protocol server
//! can hold `Box<dyn IoRead + Send>`.

use std::cell::RefCell;
use std::os::fd::AsRawFd;
use std::rc::Rc;

use crate_error::{Error, error_type, name};
use crate_io::read::{IoReadDriver, Read};
use crate_io::socket::session::{IoSession, SocketStream};
use crate_io::write::{IoWriteDriver, Write};
use crate_io::{Buffer, IoRead, IoWrite};

/// A session shared between its read and write adapters.
pub(crate) type SharedSession = Rc<RefCell<Box<dyn IoSession>>>;

fn read_error(error: std::io::Error) -> Error {
    Error::throw_sys(
        error_type(name::FILE_READ),
        error.raw_os_error().unwrap_or(0),
        "unable to read from server session",
    )
}

fn write_error(error: std::io::Error) -> Error {
    Error::throw_sys(
        error_type(name::FILE_WRITE),
        error.raw_os_error().unwrap_or(0),
        "unable to write to server session",
    )
}

/// The session file descriptor, or `-1` when the driver has none.
fn session_fd(session: &SharedSession) -> i32 {
    session.borrow().fd()
}

/// Read adapter over a shared session (client side).
pub(crate) struct SessionRead {
    session: SharedSession,
}

impl IoRead for SessionRead {
    fn open(&mut self) -> crate_error::Result<bool> {
        self.session.borrow_mut().io_read(false).open()
    }

    fn is_blocking(&self) -> bool {
        true
    }

    fn eof(&self) -> bool {
        self.session.borrow_mut().io_read(false).eof()
    }

    fn fd(&self) -> Option<i32> {
        let fd = session_fd(&self.session);
        if fd >= 0 { Some(fd) } else { None }
    }

    fn ready(&mut self, error: bool) -> crate_error::Result<bool> {
        self.session.borrow_mut().io_read(false).ready(error)
    }

    fn read(&mut self, buffer: &mut Buffer) -> crate_error::Result<usize> {
        self.session.borrow_mut().io_read(false).read(buffer)
    }

    fn read_small(&mut self, buffer: &mut Buffer) -> crate_error::Result<usize> {
        self.session.borrow_mut().io_read(false).read_small(buffer)
    }

    fn read_line(&mut self, allow_eof: bool) -> crate_error::Result<String> {
        self.session
            .borrow_mut()
            .io_read(false)
            .read_line(allow_eof)
    }

    fn read_var_int_u64(&mut self) -> crate_error::Result<u64> {
        self.session.borrow_mut().io_read(false).read_var_int_u64()
    }

    fn flush(&mut self, error_on_bytes: bool) -> crate_error::Result<u64> {
        self.session
            .borrow_mut()
            .io_read(false)
            .flush(error_on_bytes)
    }

    fn close(&mut self) -> crate_error::Result<()> {
        self.session.borrow_mut().io_read(false).close()
    }
}

/// Write adapter over a shared session (client side).
pub(crate) struct SessionWrite {
    session: SharedSession,
}

impl IoWrite for SessionWrite {
    fn open(&mut self) -> crate_error::Result<()> {
        self.session.borrow_mut().io_write().open()
    }

    fn fd(&self) -> Option<i32> {
        let fd = session_fd(&self.session);
        if fd >= 0 { Some(fd) } else { None }
    }

    fn ready(&mut self, error: bool) -> crate_error::Result<bool> {
        self.session.borrow_mut().io_write().ready(error)
    }

    fn write(&mut self, buffer: &Buffer) -> crate_error::Result<()> {
        self.session.borrow_mut().io_write().write(buffer)
    }

    fn write_line(&mut self, buffer: &Buffer) -> crate_error::Result<()> {
        self.session.borrow_mut().io_write().write_line(buffer)
    }

    fn write_str(&mut self, string: &str) -> crate_error::Result<()> {
        self.session.borrow_mut().io_write().write_str(string)
    }

    fn write_str_line(&mut self, string: &str) -> crate_error::Result<()> {
        self.session.borrow_mut().io_write().write_str_line(string)
    }

    fn write_var_int_u64(&mut self, value: u64) -> crate_error::Result<()> {
        self.session
            .borrow_mut()
            .io_write()
            .write_var_int_u64(value)
    }

    fn flush(&mut self) -> crate_error::Result<()> {
        self.session.borrow_mut().io_write().flush()
    }

    fn seek(&mut self, position: u64) -> crate_error::Result<()> {
        self.session.borrow_mut().io_write().seek(position)
    }

    fn close(&mut self) -> crate_error::Result<()> {
        self.session.borrow_mut().io_write().close()
    }
}

/// Build a read/write pair over a shared session.
pub(crate) fn session_io(session: SharedSession) -> (SessionRead, SessionWrite) {
    (
        SessionRead {
            session: session.clone(),
        },
        SessionWrite { session },
    )
}

/// Read driver over a cloned connected stream (server child side).
pub(crate) struct StreamReadDriver {
    stream: SocketStream,
    eof: bool,
}

impl StreamReadDriver {
    /// Wrap a connected stream.
    pub(crate) fn new(stream: SocketStream) -> Self {
        Self { stream, eof: false }
    }
}

impl IoReadDriver for StreamReadDriver {
    fn is_blocking(&self) -> bool {
        true
    }

    fn eof(&mut self) -> bool {
        self.eof
    }

    fn fd(&self) -> Option<i32> {
        Some(self.stream.as_raw_fd())
    }

    fn read(&mut self, buffer: &mut Buffer, _block: bool) -> crate_error::Result<usize> {
        let mut scratch = vec![0u8; buffer.remains()];
        let read = std::io::Read::read(&mut self.stream, &mut scratch).map_err(read_error)?;

        if read == 0 {
            self.eof = true;
        }

        let _ = buffer.append(&scratch[..read]);

        Ok(read)
    }
}

/// Write driver over a cloned connected stream (server child side).
pub(crate) struct StreamWriteDriver {
    stream: SocketStream,
}

impl StreamWriteDriver {
    /// Wrap a connected stream.
    pub(crate) fn new(stream: SocketStream) -> Self {
        Self { stream }
    }
}

impl IoWriteDriver for StreamWriteDriver {
    fn fd(&self) -> Option<i32> {
        Some(self.stream.as_raw_fd())
    }

    fn write(&mut self, buffer: &Buffer) -> crate_error::Result<()> {
        std::io::Write::write_all(&mut self.stream, buffer.bytes()).map_err(write_error)
    }
}

/// Build a read/write pair over two clones of a connected stream.
pub(crate) fn stream_io(
    read_stream: SocketStream,
    write_stream: SocketStream,
) -> crate_error::Result<(Read<StreamReadDriver>, Write<StreamWriteDriver>)> {
    let read = Read::new_open(StreamReadDriver::new(read_stream))?;
    let write = Write::new_open(StreamWriteDriver::new(write_stream))?;

    Ok((read, write))
}
