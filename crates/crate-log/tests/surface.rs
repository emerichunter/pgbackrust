//! Surface tests for the canonical `log.h` functions and the write-error form.
//!
//! The process-wide logger is a singleton, so every check that touches it runs inside the one
//! test below (integration test binaries are separate processes, so no other file shares it).

use std::io;

use crate_log::handler::write_error;
use crate_log::level::{LOG_LEVEL_MIN, LogLevel};

#[test]
fn log_level_enum_and_str_match_the_c_table() {
    assert_eq!(crate_log::log_level_enum(0).expect("off"), LogLevel::Off);
    assert_eq!(
        crate_log::log_level_enum(1).expect("error"),
        LogLevel::Error
    );
    assert_eq!(crate_log::log_level_enum(3).expect("info"), LogLevel::Info);
    assert_eq!(
        crate_log::log_level_enum(6).expect("trace"),
        LogLevel::Trace
    );

    let error = crate_log::log_level_enum(7).expect_err("out of range");
    assert_eq!(error.code(), 25);
    assert_eq!(
        error.message(),
        "assertion 'logLevelSeq < LOG_LEVEL_MAX' failed"
    );

    assert_eq!(crate_log::log_level_str(LogLevel::Off), "OFF");
    assert_eq!(crate_log::log_level_str(LogLevel::Info), "INFO");
    assert_eq!(crate_log::log_level_str(LogLevel::Trace), "TRACE");
}

#[test]
fn write_error_carries_file_write_code_and_strerror() {
    let error = write_error("log to stdout", io::Error::from_raw_os_error(9));
    assert_eq!(error.code(), 64);
    assert_eq!(
        error.message(),
        "unable to write log to stdout: [9] Bad file descriptor"
    );
}

#[test]
fn process_logger_init_file_set_internal_and_close() {
    // logFileSet() ignores a bogus path when file logging is off.
    crate_log::log_init(
        LogLevel::Off,
        LogLevel::Off,
        LogLevel::Off,
        false,
        0,
        1,
        false,
    )
    .expect("logInit");
    assert!(!crate_log::log_any(LogLevel::Error));
    assert!(crate_log::log_file_set("/no/such/log/file").expect("file set"));

    // Opening a real file with file logging on succeeds, and a missing directory fails without
    // aborting (warning is filtered because both console outputs are off).
    crate_log::log_init(
        LogLevel::Off,
        LogLevel::Off,
        LogLevel::Info,
        false,
        0,
        1,
        false,
    )
    .expect("logInit");
    let unique = format!(
        "pgbr-log-surface-{}-{}.log",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock before epoch")
            .as_nanos()
    );
    let path = std::env::temp_dir().join(unique);
    assert!(crate_log::log_file_set(path.to_str().expect("utf-8 path")).expect("file set"));
    assert!(crate_log::log_any(LogLevel::Info));

    assert!(
        !crate_log::log_file_set("/no/such/dir/file.log").expect("file set failure is reported")
    );

    // logInternal() is usable even when every destination is off (no writes); the range check
    // still runs in logPost without panicking.
    crate_log::log_init(
        LogLevel::Off,
        LogLevel::Off,
        LogLevel::Off,
        false,
        0,
        1,
        false,
    )
    .expect("logInit");
    crate_log::log_internal(
        LogLevel::Error,
        LOG_LEVEL_MIN..=LogLevel::Detail,
        0,
        26,
        "log.c",
        "logInternal",
        "range message",
    )
    .expect("range-filtered internal call");

    crate_log::log_close().expect("logClose");
    assert!(!crate_log::log_any(LogLevel::Error));
    let _ = std::fs::remove_file(path);
}
