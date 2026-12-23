//! PostgreSQL v3 frontend/backend protocol client over Unix socket with peer auth.
//!
//! Ported from the connection/query semantics of `src/postgres/client.c` but implemented directly
//! on the protocol wire (upstream uses libpq; this crate has zero external dependencies per
//! AGENTS.md R8 / Round 11 spec).
//!
//! # Protocol
//!
//! - **Startup** (protocol 3.0 = 196608): send StartupMessage with user, database,
//!   application_name.
//! - **Consume** AuthenticationOk / ParameterStatus / BackendKeyData / ReadyForQuery.
//! - **Simple query** ('Q'): send query string, parse RowDescription / DataRow / CommandComplete /
//!   ErrorResponse.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use crate_error::{Error, Result, error_type};

/// Result of a simple query: column names and rows of text values.
#[derive(Debug, Clone)]
pub struct QueryResult {
    /// Column names from RowDescription.
    pub columns: Vec<String>,
    /// Rows of text values (each row has the same length as columns).
    pub rows: Vec<Vec<String>>,
    /// Command tag from CommandComplete (e.g. "SELECT 1").
    pub tag: String,
}

/// A PostgreSQL client connected over a Unix socket.
pub struct PgClient {
    stream: UnixStream,
    /// Read buffer for parsing messages that may arrive split across TCP reads.
    read_buf: Vec<u8>,
}

impl std::fmt::Debug for PgClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgClient")
            .field("read_buf_len", &self.read_buf.len())
            .finish_non_exhaustive()
    }
}

impl PgClient {
    /// Connect via Unix socket to the cluster at `pgdata` on the default port (5432).
    ///
    /// See [`PgClient::connect_port`] for the connection semantics.
    ///
    /// # Errors
    ///
    /// `DbConnectError` if the socket cannot be opened or the startup packet is rejected, and
    /// `DbQueryError` if the server sends an ErrorResponse.
    pub fn connect(pgdata: &Path, database: &str, user: &str) -> Result<Self> {
        Self::connect_port(pgdata, database, user, 5432)
    }

    /// Connect via Unix socket to the cluster at `pgdata` on `port`.
    ///
    /// Uses peer auth: the server authenticates by the connecting OS user.
    /// Sends the startup packet with protocol 3.0, consumes the server's
    /// AuthenticationOk / ParameterStatus / BackendKeyData / ReadyForQuery sequence.
    ///
    /// The socket directory is read from the cluster's `postgresql.conf`
    /// (`unix_socket_directories`), falling back to `/var/run/postgresql`. The socket file is
    /// `.s.PGSQL.<port>`, so two clusters sharing one socket directory are distinguished by the
    /// configured `pg-port`.
    ///
    /// # Errors
    ///
    /// `DbConnectError` if the socket cannot be opened or the startup packet is rejected, and
    /// `DbQueryError` if the server sends an ErrorResponse.
    pub fn connect_port(pgdata: &Path, database: &str, user: &str, port: u16) -> Result<Self> {
        let sock_dir = find_socket_dir(pgdata);
        let sock_path = sock_dir.join(format!(".s.PGSQL.{port}"));

        let stream = UnixStream::connect(&sock_path).map_err(|e| {
            Error::throw(
                error_type("db-connect"),
                format!(
                    "unable to connect to PostgreSQL socket {}: {e}",
                    sock_path.display()
                ),
            )
        })?;

        let mut client = Self {
            stream,
            read_buf: Vec::with_capacity(8192),
        };

        client.send_startup(user, database)?;

        // Consume server messages until ReadyForQuery
        loop {
            let msg = client.read_message()?;
            match msg.tag {
                b'Z' => break,
                b'E' => {
                    return Err(Error::throw(
                        error_type("db-query"),
                        parse_error_response(&msg.payload),
                    ));
                }
                b'S' | b'K' | b'R' => {}
                _ => {}
            }
        }

        Ok(client)
    }

    /// Execute a simple query and return the result.
    ///
    /// # Errors
    ///
    /// `DbQueryError` with the server's `ErrorResponse` text on query failure.
    pub fn simple_query(&mut self, query: &str) -> Result<QueryResult> {
        self.send_query(query)?;

        let mut columns = Vec::new();
        let mut rows = Vec::new();
        let mut tag = String::new();
        let mut error: Option<String> = None;

        loop {
            let msg = self.read_message()?;
            match msg.tag {
                b'T' => {
                    columns = parse_row_description(&msg.payload);
                }
                b'D' => {
                    let row = parse_data_row(&msg.payload);
                    // Sanity: row length should match column count
                    if !columns.is_empty() && row.len() != columns.len() {
                        return Err(Error::throw(
                            error_type("db-query"),
                            format!(
                                "DataRow column count {} does not match RowDescription count {}",
                                row.len(),
                                columns.len()
                            ),
                        ));
                    }
                    rows.push(row);
                }
                b'C' => {
                    tag = parse_command_complete(&msg.payload);
                }
                b'Z' => {
                    // ReadyForQuery — done
                    break;
                }
                b'E' => {
                    // Record the error but keep draining so the trailing ReadyForQuery is
                    // consumed and the next query on this session starts clean.
                    if error.is_none() {
                        error = Some(parse_error_response(&msg.payload));
                    }
                }
                b'N' => {
                    // Notice — ignore
                }
                _ => {}
            }
        }

        if let Some(err) = error {
            return Err(Error::throw(error_type("db-query"), err));
        }

        Ok(QueryResult { columns, rows, tag })
    }

    fn send_startup(&mut self, user: &str, database: &str) -> Result<()> {
        let mut buf = Vec::new();

        // Protocol version 3.0 = 196608
        buf.extend_from_slice(&196608i32.to_be_bytes());

        // Key-value pairs
        buf.extend_from_slice(b"user\0");
        buf.extend_from_slice(user.as_bytes());
        buf.push(0);

        buf.extend_from_slice(b"database\0");
        buf.extend_from_slice(database.as_bytes());
        buf.push(0);

        buf.extend_from_slice(b"application_name\0");
        buf.extend_from_slice(b"pgbackrust\0");

        // Terminating zero byte
        buf.push(0);

        // Prepend length (including self: 4 + the rest of the packet)
        let total_len = 4 + buf.len();
        let len_bytes = (total_len as i32).to_be_bytes();
        let mut packet = Vec::with_capacity(4 + buf.len());
        packet.extend_from_slice(&len_bytes);
        packet.extend_from_slice(&buf);

        self.stream.write_all(&packet).map_err(|e| {
            Error::throw(
                error_type("db-query"),
                format!("failed to send startup packet: {e}"),
            )
        })?;

        Ok(())
    }

    fn send_query(&mut self, query: &str) -> Result<()> {
        let mut buf = Vec::new();
        buf.push(b'Q');
        // Length includes self (4 bytes) + query + null terminator
        let len = (4 + query.len() + 1) as i32;
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(query.as_bytes());
        buf.push(0);

        self.stream.write_all(&buf).map_err(|e| {
            Error::throw(error_type("db-query"), format!("failed to send query: {e}"))
        })?;

        Ok(())
    }

    /// Read one protocol message, handling splits across reads.
    fn read_message(&mut self) -> Result<Message> {
        // We need at least 5 bytes: 1 tag + 4 length
        while self.read_buf.len() < 5 {
            self.fill_buffer()?;
        }

        let tag = self.read_buf[0];
        let len = i32::from_be_bytes(self.read_buf[1..5].try_into().unwrap());
        let len = usize::try_from(len).map_err(|_| {
            Error::throw(
                error_type("db-query"),
                format!("invalid message length {len}"),
            )
        })?;

        if len < 4 {
            return Err(Error::throw(
                error_type("db-query"),
                format!("invalid message length {len} (minimum 4)"),
            ));
        }

        let total_needed = 1 + len;
        while self.read_buf.len() < total_needed {
            self.fill_buffer()?;
        }

        let _payload_len = len - 4;
        let payload = self.read_buf[5..1 + len].to_vec();
        self.read_buf.drain(..1 + len);

        Ok(Message { tag, payload })
    }

    fn fill_buffer(&mut self) -> Result<()> {
        let mut chunk = [0u8; 4096];
        let n = self.stream.read(&mut chunk).map_err(|e| {
            Error::throw(
                error_type("db-query"),
                format!("read from server failed: {e}"),
            )
        })?;

        if n == 0 {
            return Err(Error::throw(
                error_type("db-query"),
                "connection closed by server",
            ));
        }

        self.read_buf.extend_from_slice(&chunk[..n]);
        Ok(())
    }
}

/// A raw protocol message.
struct Message {
    tag: u8,
    payload: Vec<u8>,
}

/// Parse an ErrorResponse or NoticeResponse payload into a human-readable string.
///
/// Format: repeated field_type(1 byte) + string\0, terminated by \0.
fn parse_error_response(payload: &[u8]) -> String {
    let mut parts = Vec::new();
    let mut i = 0;

    while i < payload.len() {
        let field_type = payload[i];
        i += 1;

        if field_type == 0 {
            break;
        }

        let end = payload[i..]
            .iter()
            .position(|&b| b == 0)
            .map(|pos| i + pos)
            .unwrap_or(payload.len());

        if field_type == b'M' || field_type == b'S' || field_type == b'H' {
            let text = String::from_utf8_lossy(&payload[i..end]);
            if field_type == b'M' {
                parts.push(text.into_owned());
            }
        }

        i = end + 1;
    }

    let msg = parts.join("\n");
    if msg.is_empty() {
        "unknown database error".to_string()
    } else {
        format!("unable to execute query: {msg}")
    }
}

/// Parse RowDescription payload.
///
/// Format: Int16 column_count, then per column: name\0, table_oid(Int32), attr(Int16),
/// type_oid(Int32), type_size(Int16), type_mod(Int32), format_code(Int16).
fn parse_row_description(payload: &[u8]) -> Vec<String> {
    if payload.len() < 2 {
        return Vec::new();
    }

    let count = i16::from_be_bytes([payload[0], payload[1]]) as usize;
    let mut columns = Vec::with_capacity(count);
    let mut pos = 2;

    for _ in 0..count {
        if pos >= payload.len() {
            break;
        }

        let end = payload[pos..]
            .iter()
            .position(|&b| b == 0)
            .map(|p| pos + p)
            .unwrap_or(payload.len());

        let name = String::from_utf8_lossy(&payload[pos..end]).into_owned();
        columns.push(name);

        pos = end + 1 + 18; // skip: \0 + 18 bytes of fixed-width column metadata
    }

    columns
}

/// Parse DataRow payload.
///
/// Format: Int16 column_count, then per column: Int32 length (-1 = NULL), data bytes.
fn parse_data_row(payload: &[u8]) -> Vec<String> {
    if payload.len() < 2 {
        return Vec::new();
    }

    let count = i16::from_be_bytes([payload[0], payload[1]]) as usize;
    let mut row = Vec::with_capacity(count);
    let mut pos = 2;

    for _ in 0..count {
        if pos + 4 > payload.len() {
            row.push(String::new());
            break;
        }

        let len = i32::from_be_bytes([
            payload[pos],
            payload[pos + 1],
            payload[pos + 2],
            payload[pos + 3],
        ]);
        pos += 4;

        if len == -1 {
            // NULL
            row.push(String::new());
        } else if len == 0 {
            // Empty string (not NULL)
            row.push(String::new());
        } else {
            let len = len as usize;
            let end = (pos + len).min(payload.len());
            row.push(String::from_utf8_lossy(&payload[pos..end]).into_owned());
            pos = end;
        }
    }

    row
}

/// Parse CommandComplete payload (null-terminated tag string).
fn parse_command_complete(payload: &[u8]) -> String {
    let end = payload
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(payload.len());
    String::from_utf8_lossy(&payload[..end]).into_owned()
}

/// Find the Unix socket directory for the cluster.
///
/// Reads `unix_socket_directories` from `postgresql.conf` in the cluster's
/// data directory, falling back to `/var/run/postgresql` if the config is
/// unreadable or the setting is not found.
fn find_socket_dir(pgdata: &Path) -> PathBuf {
    let conf_path = pgdata.join("postgresql.conf");
    if let Ok(file) = std::fs::File::open(&conf_path) {
        let reader = BufReader::new(file);
        for line in reader.lines().map_while(std::result::Result::ok) {
            let trimmed = line.trim();
            if trimmed.starts_with("unix_socket_directories") {
                if let Some(val) = trimmed
                    .split('=')
                    .nth(1)
                    .map(|s| s.trim().trim_matches('\''))
                {
                    if !val.is_empty() {
                        return PathBuf::from(val);
                    }
                }
            }
        }
    }
    PathBuf::from("/var/run/postgresql")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_error_response() {
        // Minimal ErrorResponse: 'M' + message + \0 + \0
        let payload = b"Mtest error message\0\0";
        assert_eq!(
            parse_error_response(payload),
            "unable to execute query: test error message"
        );
    }

    #[test]
    fn test_connect_missing_socket_is_db_connect() {
        // A conf that points the socket at a directory that does not exist forces the
        // connection attempt to fail before any protocol exchange.
        let dir = std::env::temp_dir().join(format!("pgbr-client-missing-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        std::fs::write(
            dir.join("postgresql.conf"),
            "unix_socket_directories = '/nonexistent-pgbr-socket-dir-xyz'\n",
        )
        .expect("write conf");

        let err = PgClient::connect(&dir, "postgres", "postgres")
            .expect_err("connect to a missing socket must fail");
        assert_eq!(err.error_type(), error_type("db-connect"));
        assert!(
            err.message()
                .contains("unable to connect to PostgreSQL socket"),
            "unexpected message: {}",
            err.message()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_parse_row_description_empty() {
        let result = parse_row_description(&[]);
        assert!(result.is_empty());
    }

    #[test]
    fn test_parse_data_row_empty() {
        let result = parse_data_row(&[]);
        assert!(result.is_empty());
    }
}
