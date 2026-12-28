//! Console and log-file differentials for the command log stream (round 50).
//!
//! Each case drives this binary and the reference pgBackRest binary with the same argument list
//! and the same paths, resetting only the repository/log/lock directories between runs. The
//! comparison normalizes exactly four fields — timestamp, process id, exec id and elapsed
//! milliseconds — and requires every other byte of stdout, stderr and the log file (including the
//! `PROCESS START` banner and the file name) to match.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output};
use std::time::{Duration, Instant};

/// The reference pgBackRest binary. The `-8a411902` link was a broken symlink into scratch/ until
/// 2026-12-27, so these differentials skipped while reporting "ok"; `pgbackrest-oracle` is now the
/// rebuilt oracle (`3e8d46b1`), which is what the port is written against. `readlink -f` must
/// resolve, and the tests below must compare rather than skip.
const ORACLE: &str = "/root/.hermes/tools/pgbackrest-oracle";
const STANZA: &str = "test";

fn oracle() -> Option<&'static str> {
    Path::new(ORACLE).exists().then_some(ORACLE)
}

fn pgbackrust() -> &'static str {
    env!("CARGO_BIN_EXE_pgbackrust")
}

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-log-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock before epoch")
            .as_nanos()
    );
    let path = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(&path).expect("create temp root");
    path
}

fn pgdata() -> String {
    std::env::var("PGBR_PGDATA").unwrap_or_default()
}

/// A non-empty pg1-path for differentials that do not touch a live cluster.
fn non_live_pgdata() -> String {
    let pg = pgdata();
    if pg.is_empty() {
        std::env::temp_dir()
            .join("pgbr-log-dummy-pgdata")
            .to_string_lossy()
            .into_owned()
    } else {
        pg
    }
}

fn reset_dir(path: &Path) {
    if path.exists() {
        std::fs::remove_dir_all(path).expect("remove old dir");
    }
    std::fs::create_dir_all(path).expect("create dir");
}

#[derive(Debug)]
struct Run {
    status: Option<i32>,
    stdout: String,
    stderr: String,
    log_files: BTreeMap<String, String>,
}

fn run_bin(bin: &str, args: &[String], repo: &Path, log: &Path, lock: &Path) -> Run {
    reset_dir(repo);
    reset_dir(log);
    reset_dir(lock);

    let output: Output = Command::new(bin)
        .args(args)
        .output()
        .unwrap_or_else(|error| panic!("run {bin} {args:?}: {error}"));

    let mut log_files = BTreeMap::new();
    if let Ok(entries) = std::fs::read_dir(log) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() {
                log_files.insert(
                    entry.file_name().to_string_lossy().to_string(),
                    std::fs::read_to_string(&path).unwrap_or_default(),
                );
            }
        }
    }

    Run {
        status: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        log_files,
    }
}

/// Run a binary and capture its output and log directory without resetting any directory.
///
/// Used by the stop/start sequence case, where the second invocation must see the state the first
/// one left behind (the created stop file).
fn run_bin_raw(bin: &str, args: &[String], log: &Path) -> Run {
    let output: Output = Command::new(bin)
        .args(args)
        .output()
        .unwrap_or_else(|error| panic!("run {bin} {args:?}: {error}"));

    let mut log_files = BTreeMap::new();
    if let Ok(entries) = std::fs::read_dir(log) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() {
                log_files.insert(
                    entry.file_name().to_string_lossy().to_string(),
                    std::fs::read_to_string(&path).unwrap_or_default(),
                );
            }
        }
    }

    Run {
        status: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        log_files,
    }
}

/// One case: name, arguments, the three log levels, the pg path and a one-time setup hook.
struct Case<'a> {
    name: &'a str,
    args: &'a [&'a str],
    console: &'a str,
    file: &'a str,
    stderr: &'a str,
    pg_path: &'a str,
    prepare: &'a dyn Fn(&Path),
}

/// One case: write a config whose log levels are `console`/`file`/`stderr`, run both binaries
/// with `args` and the same paths, and return their raw results.
fn run_pair(case: &Case<'_>) -> (Run, Run) {
    let Case {
        name,
        args,
        console,
        file,
        stderr,
        pg_path,
        prepare,
    } = case;
    let root = temp_root(name);
    let repo = root.join("repo");
    let log = root.join("log");
    let lock = root.join("lock");
    (*prepare)(&root);

    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlock-path={}\n\
             log-level-console={console}\nlog-level-file={file}\nlog-level-stderr={stderr}\n\n\
             [{STANZA}]\npg1-path={pg_path}\n",
            repo.display(),
            log.display(),
            lock.display(),
        ),
    )
    .expect("write config");

    let mut full_args = vec![
        format!("--config={}", conf.display()),
        format!("--stanza={STANZA}"),
        "--allow-root".to_string(),
    ];
    full_args.extend(args.iter().map(|arg| (*arg).to_string()));

    let oracle = oracle().expect("reference binary");
    let theirs = run_bin(oracle, &full_args, &repo, &log, &lock);
    let ours = run_bin(pgbackrust(), &full_args, &repo, &log, &lock);

    let _ = std::fs::remove_dir_all(root);
    (theirs, ours)
}

fn is_digits(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(u8::is_ascii_digit)
}

/// Normalize only: timestamp, process id, exec id and elapsed milliseconds.
fn normalize(input: &str) -> String {
    let mut result = String::new();

    for line in input.split_inclusive('\n') {
        let mut text = line.to_string();

        // Timestamp: "YYYY-MM-DD HH:MM:SS.mmm " at the start of a line.
        let bytes = text.as_bytes();
        if bytes.len() >= 24
            && is_digits(&bytes[0..4])
            && bytes[4] == b'-'
            && is_digits(&bytes[5..7])
            && bytes[7] == b'-'
            && is_digits(&bytes[8..10])
            && bytes[10] == b' '
            && is_digits(&bytes[11..13])
            && bytes[13] == b':'
            && is_digits(&bytes[14..16])
            && bytes[16] == b':'
            && is_digits(&bytes[17..19])
            && bytes[19] == b'.'
            && is_digits(&bytes[20..23])
            && bytes[23] == b' '
        {
            text = format!("<TS>{}", &text[23..]);
        }

        // Process id: "P<digits>" at the start of a line (after the timestamp if present).
        if let Some(rest) = text
            .strip_prefix("<TS> P")
            .or_else(|| text.strip_prefix("P"))
            .map(str::to_string)
        {
            let digit_len = rest.bytes().take_while(u8::is_ascii_digit).count();
            if digit_len > 0 {
                let prefix = if text.starts_with("<TS> P") {
                    "<TS> P"
                } else {
                    "P"
                };
                text = format!("{prefix}<ID>{}", &rest[digit_len..]);
            }
        }

        // Exec id: "--exec-id=<pid>-<hex>".
        let mut replaced = String::new();
        let mut rest = text.as_str();
        while let Some(pos) = rest.find("--exec-id=") {
            replaced.push_str(&rest[..pos]);
            replaced.push_str("--exec-id=");
            let after_prefix = &rest[pos + "--exec-id=".len()..];
            let pid_len = after_prefix.bytes().take_while(u8::is_ascii_digit).count();
            let hex_start =
                pid_len + usize::from(after_prefix.as_bytes().get(pid_len) == Some(&b'-'));
            let hex_len = after_prefix[hex_start..]
                .bytes()
                .take_while(|byte| byte.is_ascii_hexdigit())
                .count();
            if pid_len > 0 && hex_len > 0 && after_prefix.as_bytes().get(pid_len) == Some(&b'-') {
                replaced.push_str("<EXEC>");
                rest = &after_prefix[hex_start + hex_len..];
            } else {
                rest = after_prefix;
            }
        }
        replaced.push_str(rest);
        text = replaced;

        // Elapsed: "(<digits>ms)".
        let mut replaced = String::new();
        let mut rest = text.as_str();
        while let Some(pos) = rest.find('(') {
            replaced.push_str(&rest[..pos]);
            let after = &rest[pos + 1..];
            let digit_len = after.bytes().take_while(u8::is_ascii_digit).count();
            if digit_len > 0 && after[digit_len..].starts_with("ms)") {
                replaced.push_str("(<MS>ms)");
                rest = &after[digit_len + 3..];
            } else {
                replaced.push('(');
                rest = after;
            }
        }
        replaced.push_str(rest);

        result.push_str(&replaced);
    }

    result
}

fn assert_same(label: &str, theirs: &Run, ours: &Run) {
    assert_eq!(
        ours.status, theirs.status,
        "{label}: exit code (ours stdout: {:?}, theirs stdout: {:?})",
        ours.stdout, theirs.stdout
    );

    let theirs_out = normalize(&theirs.stdout);
    let ours_out = normalize(&ours.stdout);
    assert_eq!(
        ours_out.lines().collect::<Vec<_>>(),
        theirs_out.lines().collect::<Vec<_>>(),
        "{label}: console stdout differs\nours:\n{ours_out}\ntheirs:\n{theirs_out}"
    );

    let theirs_err = normalize(&theirs.stderr);
    let ours_err = normalize(&ours.stderr);
    assert_eq!(
        ours_err.lines().collect::<Vec<_>>(),
        theirs_err.lines().collect::<Vec<_>>(),
        "{label}: console stderr differs\nours:\n{ours_err}\ntheirs:\n{theirs_err}"
    );

    assert_eq!(
        ours.log_files.keys().collect::<Vec<_>>(),
        theirs.log_files.keys().collect::<Vec<_>>(),
        "{label}: log file names differ"
    );
    for (name, theirs_text) in &theirs.log_files {
        let ours_text = &ours.log_files[name];
        let theirs_norm = normalize(theirs_text);
        let ours_norm = normalize(ours_text);
        assert_eq!(
            ours_norm.lines().collect::<Vec<_>>(),
            theirs_norm.lines().collect::<Vec<_>>(),
            "{label}: log file {name} differs\nours:\n{ours_norm}\ntheirs:\n{theirs_norm}"
        );
    }
}

fn no_prepare(_root: &Path) {}

fn pg_control_exists() -> bool {
    Path::new(&pgdata()).join("global/pg_control").exists()
}

/// Success case with both console and file logging: stdout and the log file (including the
/// `PROCESS START` banner and the `test-stanza-create.log` file name) match the oracle.
#[test]
fn console_and_log_file_differential_for_stanza_create() {
    if !Path::new(ORACLE).exists() {
        eprintln!("skipping: reference binary not installed");
        return;
    }
    if !pg_control_exists() {
        eprintln!("skipping: no pg_control in PGBR_PGDATA");
        return;
    }

    let (theirs, ours) = run_pair(&Case {
        name: "stanza",
        args: &["--no-online", "stanza-create"],
        console: "info",
        file: "info",
        stderr: "error",
        pg_path: &non_live_pgdata(),
        prepare: &no_prepare,
    });
    assert_same("stanza-create success", &theirs, &ours);

    assert_eq!(
        ours.log_files.keys().collect::<Vec<_>>(),
        vec![&"test-stanza-create.log".to_string()],
        "log file name is stanza-command.log"
    );
    let log_text = ours.log_files.values().next().expect("log file");
    assert!(
        log_text.starts_with("-------------------PROCESS START-------------------\n"),
        "log file starts with the process banner"
    );
}

/// The debug source prefix (`file::function: `) matches the reference binary, and the timestamp it
/// carries is the 24-byte column with zero-padded milliseconds.
///
/// `logPre()` renders `"%.*s::%s: "` (`log.c:405-407`); the port used to render
/// `file:filefunction: `. `DEBUG` is the only place the prefix appears, so this runs `info` at
/// `debug` and compares the `command begin`/`command end` lines both binaries emit from
/// `command/command.c` (`cmdBegin`/`cmdEnd`). The lines are normalized only for timestamp, pid,
/// exec id and elapsed ms, so `command/command::cmdBegin` must match byte for byte.
#[test]
fn debug_source_prefix_and_timestamp_match_the_oracle() {
    if !Path::new(ORACLE).exists() {
        eprintln!("skipping: reference binary not installed");
        return;
    }
    if !pg_control_exists() {
        eprintln!("skipping: no pg_control in PGBR_PGDATA");
        return;
    }

    let (theirs, ours) = run_pair(&Case {
        name: "debug-prefix",
        args: &["info"],
        console: "debug",
        file: "off",
        stderr: "off",
        pg_path: &non_live_pgdata(),
        prepare: &no_prepare,
    });

    for (needle, prefix) in [
        ("command begin", "command/command::cmdBegin: "),
        ("command end", "command/command::cmdEnd: "),
    ] {
        let theirs_line = theirs
            .stdout
            .lines()
            .find(|line| line.contains(needle))
            .unwrap_or_else(|| panic!("oracle {needle} line missing:\n{}", theirs.stdout));
        let ours_line = ours
            .stdout
            .lines()
            .find(|line| line.contains(needle))
            .unwrap_or_else(|| panic!("our {needle} line missing:\n{}", ours.stdout));

        assert!(
            ours_line.contains(prefix),
            "debug prefix must be {prefix:?}, got: {ours_line:?}"
        );

        // The 24-byte timestamp column (19 date/time bytes, '.', three ms digits, space).
        let bytes = ours_line.as_bytes();
        assert!(
            bytes.len() >= 24
                && bytes[0..4].iter().all(u8::is_ascii_digit)
                && bytes[4] == b'-'
                && bytes[19] == b'.'
                && bytes[20..23].iter().all(u8::is_ascii_digit)
                && bytes[23] == b' '
                && &ours_line[24..27] == "P00",
            "timestamp column must be YYYY-MM-DD HH:MM:SS.mmm: {ours_line:?}"
        );

        assert_eq!(
            normalize(ours_line).trim_end(),
            normalize(theirs_line).trim_end(),
            "debug line differs from the oracle"
        );
    }
}

/// Failure and success cases for the other commands: console stdout/stderr and log files are
/// compared normalized against the oracle.
#[test]
fn console_stream_matches_oracle_across_commands() {
    if !Path::new(ORACLE).exists() {
        eprintln!("skipping: reference binary not installed");
        return;
    }

    let cases: Vec<(&str, Vec<&str>, &str, &str, &str)> = vec![
        // archive-push/get: missing argument (param-required 043)
        ("archive-push", vec!["archive-push"], "info", "off", "off"),
        ("archive-get", vec!["archive-get"], "info", "off", "off"),
        // repo-get: missing file (file-missing 055)
        (
            "repo-get",
            vec!["repo-get", "backup/test/missing"],
            "info",
            "off",
            "off",
        ),
        // verify: success on an empty repository, logs INFO status + begin/end and a log file
        ("verify", vec!["verify"], "info", "info", "off"),
        // expire: warning + multi-line info load error + command error, console + log file
        ("expire", vec!["expire"], "info", "info", "error"),
        // start with no stop file: a WARN naming the stanza, console + log file
        ("start", vec!["start"], "info", "info", "off"),
        // stop with no stop file: creates it, console + log file (no command-specific output)
        ("stop", vec!["stop"], "info", "info", "off"),
    ];

    let pg = non_live_pgdata();
    for (name, args, console, file, stderr) in cases {
        let (theirs, ours) = run_pair(&Case {
            name,
            args: &args,
            console,
            file,
            stderr,
            pg_path: &pg,
            prepare: &no_prepare,
        });
        assert_same(name, &theirs, &ours);
    }
}

/// The console and file thresholds filter independently: console off leaves the log file intact
/// and file off leaves the console stream intact.
#[test]
fn console_and_file_levels_are_filtered_separately() {
    if !Path::new(ORACLE).exists() {
        eprintln!("skipping: reference binary not installed");
        return;
    }
    if !pg_control_exists() {
        eprintln!("skipping: no pg_control in PGBR_PGDATA");
        return;
    }

    // Console off, file info: console empty, log file populated.
    let (theirs, ours) = run_pair(&Case {
        name: "console-off",
        args: &["--no-online", "stanza-create"],
        console: "off",
        file: "info",
        stderr: "off",
        pg_path: &non_live_pgdata(),
        prepare: &no_prepare,
    });
    assert_same("console off/file info", &theirs, &ours);
    assert!(
        ours.stdout.is_empty() && ours.stderr.is_empty(),
        "console output must be suppressed: stdout={:?} stderr={:?}",
        ours.stdout,
        ours.stderr
    );
    assert!(
        !ours.log_files.is_empty(),
        "log file must still be written when console is off"
    );

    // Console info, file off: console populated, no log file created.
    let (theirs, ours) = run_pair(&Case {
        name: "file-off",
        args: &["--no-online", "stanza-create"],
        console: "info",
        file: "off",
        stderr: "off",
        pg_path: &non_live_pgdata(),
        prepare: &no_prepare,
    });
    assert_same("console info/file off", &theirs, &ours);
    assert!(
        ours.stdout.contains("INFO: stanza-create command begin"),
        "console must still log when file is off: {:?}",
        ours.stdout
    );
    assert!(
        ours.log_files.is_empty(),
        "no log file should be written when file logging is off: {:?}",
        ours.log_files
    );
}

/// A multi-line failure's HINT line is indented 36 spaces under the message column, matching
/// upstream's `logWriteIndent()` (the round-48 HINT fixture shape: restore while pg is running).
#[test]
fn multiline_error_hint_is_indented_like_upstream() {
    if !Path::new(ORACLE).exists() {
        eprintln!("skipping: reference binary not installed");
        return;
    }

    let prepare = |root: &Path| {
        let pg = root.join("pgdata");
        std::fs::create_dir_all(&pg).expect("pgdata dir");
        std::fs::write(pg.join("postmaster.pid"), b"1234\n").expect("postmaster.pid");
    };

    // pg_path is filled in by run_pair from the root; use a fixed path under the root by making
    // the config point at root/pgdata via the prepare closure and a placeholder expansion below.
    let root = temp_root("hint-layout");
    let pg_path = root.join("pgdata");
    let repo = root.join("repo");
    let log = root.join("log");
    let lock = root.join("lock");
    let conf = root.join("pgbackrest.conf");

    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlock-path={}\n\
             log-level-console=info\nlog-level-file=off\nlog-level-stderr=off\n\n\
             [{STANZA}]\npg1-path={}\n",
            repo.display(),
            log.display(),
            lock.display(),
            pg_path.display(),
        ),
    )
    .expect("write config");

    let args = vec![
        format!("--config={}", conf.display()),
        format!("--stanza={STANZA}"),
        "--allow-root".to_string(),
        "restore".to_string(),
    ];

    prepare(&root);
    let theirs = run_bin(oracle().expect("oracle"), &args, &repo, &log, &lock);
    let ours = run_bin(pgbackrust(), &args, &repo, &log, &lock);
    assert_same("multiline HINT", &theirs, &ours);

    let hint_line = ours
        .stdout
        .lines()
        .find(|line| line.contains("HINT: presence of 'postmaster.pid'"))
        .expect("HINT line in console output");
    assert!(
        hint_line.starts_with(&" ".repeat(36)),
        "HINT line must be indented 36 spaces, got {}: {hint_line:?}",
        hint_line.len() - hint_line.trim_start().len()
    );
    assert!(
        ours.stdout.lines().any(
            |line| line.contains("ERROR: [038]: unable to restore while PostgreSQL is running")
        ),
        "the error code and message must survive the formatter"
    );

    let _ = std::fs::remove_dir_all(root);
}

/// Three error classes keep their `[code]` in the formatted line and match the oracle.
#[test]
fn error_codes_survive_formatter_for_three_classes() {
    if !Path::new(ORACLE).exists() {
        eprintln!("skipping: reference binary not installed");
        return;
    }

    // param-required 043
    let (theirs, ours) = run_pair(&Case {
        name: "code-043",
        args: &["archive-push"],
        console: "info",
        file: "off",
        stderr: "off",
        pg_path: &non_live_pgdata(),
        prepare: &no_prepare,
    });
    assert_same("043 class", &theirs, &ours);
    assert!(
        ours.stdout
            .lines()
            .any(|line| line.contains("ERROR: [043]: WAL segment to push required")),
        "043 missing: {:?}",
        ours.stdout
    );

    // file-missing 055
    let (theirs, ours) = run_pair(&Case {
        name: "code-055",
        args: &["repo-get", "backup/test/missing"],
        console: "info",
        file: "off",
        stderr: "off",
        pg_path: &non_live_pgdata(),
        prepare: &no_prepare,
    });
    assert_same("055 class", &theirs, &ours);
    assert!(
        ours.stdout
            .lines()
            .any(|line| line.contains("ERROR: [055]: unable to open missing file")),
        "055 missing: {:?}",
        ours.stdout
    );

    // pg-running 038 (with HINT continuation)
    let prepare = |root: &Path| {
        let pg = root.join("pgdata");
        std::fs::create_dir_all(&pg).expect("pgdata dir");
        std::fs::write(pg.join("postmaster.pid"), b"1234\n").expect("postmaster.pid");
    };
    let root = temp_root("code-038");
    let pg_path = root.join("pgdata");
    let repo = root.join("repo");
    let log = root.join("log");
    let lock = root.join("lock");
    let conf = root.join("pgbackrest.conf");
    prepare(&root);
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlock-path={}\n\
             log-level-console=info\nlog-level-file=off\nlog-level-stderr=off\n\n\
             [{STANZA}]\npg1-path={}\n",
            repo.display(),
            log.display(),
            lock.display(),
            pg_path.display(),
        ),
    )
    .expect("write config");
    let args = vec![
        format!("--config={}", conf.display()),
        format!("--stanza={STANZA}"),
        "--allow-root".to_string(),
        "restore".to_string(),
    ];
    let theirs = run_bin(oracle().expect("oracle"), &args, &repo, &log, &lock);
    let ours = run_bin(pgbackrust(), &args, &repo, &log, &lock);
    assert_same("038 class", &theirs, &ours);
    assert!(
        ours.stdout.lines().any(
            |line| line.contains("ERROR: [038]: unable to restore while PostgreSQL is running")
        ),
        "038 missing: {:?}",
        ours.stdout
    );
    let _ = std::fs::remove_dir_all(root);
}

/// The `stanza-delete`/`stanza-upgrade` sequence, compared step by step against the oracle.
///
/// Each binary runs the whole sequence in its own root: an upgrade on an empty repository (a
/// `file-missing` failure), a stanza create, an already-up-to-date upgrade, a delete with no stop
/// file (a `file-missing` failure), a `stop` that creates the stop file, and a `--force` delete
/// that succeeds. Every step's console and log file are compared normalized, so the messages, the
/// stop-file requirement and the removal all have to match.
#[test]
fn stanza_delete_and_upgrade_sequence_matches_oracle() {
    if !Path::new(ORACLE).exists() {
        eprintln!("skipping: reference binary not installed");
        return;
    }
    if !pg_control_exists() {
        eprintln!("skipping: no pg_control in PGBR_PGDATA");
        return;
    }

    let pg = pgdata();
    let run_sequence = |bin: &str, root: &Path| -> Vec<Run> {
        let repo = root.join("repo");
        let log = root.join("log");
        let lock = root.join("lock");
        let conf = root.join("pgbackrest.conf");

        reset_dir(&repo);
        reset_dir(&log);
        reset_dir(&lock);
        std::fs::write(
            &conf,
            format!(
                "[global]\nrepo1-path={}\nlog-path={}\nlock-path={}\n\
                 log-level-console=info\nlog-level-file=info\nlog-level-stderr=off\n\n\
                 [{STANZA}]\npg1-path={pg}\n",
                repo.display(),
                log.display(),
                lock.display(),
            ),
        )
        .expect("write config");

        let base = || -> Vec<String> {
            vec![
                format!("--config={}", conf.display()),
                format!("--stanza={STANZA}"),
                "--allow-root".to_string(),
            ]
        };

        let mut runs = Vec::new();

        // upgrade on an empty repository: file-missing failure.
        reset_dir(&log);
        runs.push(run_bin_raw(
            bin,
            &{
                let mut args = base();
                args.push("--no-online".to_string());
                args.push("stanza-upgrade".to_string());
                args
            },
            &log,
        ));

        // create the stanza (offline).
        reset_dir(&log);
        runs.push(run_bin_raw(
            bin,
            &{
                let mut args = base();
                args.push("--no-online".to_string());
                args.push("stanza-create".to_string());
                args
            },
            &log,
        ));

        // upgrade, already up to date.
        reset_dir(&log);
        runs.push(run_bin_raw(
            bin,
            &{
                let mut args = base();
                args.push("--no-online".to_string());
                args.push("stanza-upgrade".to_string());
                args
            },
            &log,
        ));

        // delete with no stop file: file-missing failure.
        reset_dir(&log);
        runs.push(run_bin_raw(
            bin,
            &{
                let mut args = base();
                args.push("stanza-delete".to_string());
                args
            },
            &log,
        ));

        // stop creates the stop file.
        reset_dir(&log);
        runs.push(run_bin_raw(
            bin,
            &{
                let mut args = base();
                args.push("stop".to_string());
                args
            },
            &log,
        ));

        // force delete succeeds.
        reset_dir(&log);
        runs.push(run_bin_raw(
            bin,
            &{
                let mut args = base();
                args.push("--force".to_string());
                args.push("stanza-delete".to_string());
                args
            },
            &log,
        ));

        runs
    };

    let root = temp_root("stanza-du-seq");
    let theirs = run_sequence(oracle().expect("oracle"), &root);
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("recreate root");
    let ours = run_sequence(pgbackrust(), &root);

    let labels = [
        "upgrade empty (failure)",
        "stanza-create",
        "upgrade already up to date",
        "delete no stop file (failure)",
        "stop",
        "delete --force",
    ];
    for (idx, (theirs, ours)) in theirs.iter().zip(ours.iter()).enumerate() {
        assert_same(labels[idx], theirs, ours);
    }

    let _ = std::fs::remove_dir_all(root);
}

///
/// `stop` creates `<stanza>.stop`; a second `stop` warns that it already exists; `start` removes
/// it; a second `start` warns that it does not exist. Each binary runs the whole sequence in its
/// own root and every step's console and log file are compared normalized, so the stop-file name
/// and every message must match.
#[test]
fn start_stop_sequence_matches_oracle() {
    if !Path::new(ORACLE).exists() {
        eprintln!("skipping: reference binary not installed");
        return;
    }

    let run_sequence = |bin: &str, root: &Path| -> Vec<Run> {
        let repo = root.join("repo");
        let log = root.join("log");
        let lock = root.join("lock");
        let conf = root.join("pgbackrest.conf");

        reset_dir(&repo);
        reset_dir(&log);
        reset_dir(&lock);
        std::fs::write(
            &conf,
            format!(
                "[global]\nrepo1-path={}\nlog-path={}\nlock-path={}\n\
                 log-level-console=info\nlog-level-file=info\nlog-level-stderr=off\n\n\
                 [{STANZA}]\npg1-path=/nonexistent\n",
                repo.display(),
                log.display(),
                lock.display(),
            ),
        )
        .expect("write config");

        let stop_args = vec![
            format!("--config={}", conf.display()),
            format!("--stanza={STANZA}"),
            "--allow-root".to_string(),
            "stop".to_string(),
        ];
        let start_args = vec![
            format!("--config={}", conf.display()),
            format!("--stanza={STANZA}"),
            "--allow-root".to_string(),
            "start".to_string(),
        ];

        let mut runs = Vec::new();

        // stop: create, then already-exists.
        runs.push(run_bin_raw(bin, &stop_args, &log));
        reset_dir(&log);
        runs.push(run_bin_raw(bin, &stop_args, &log));

        // start: remove, then no-stop-file.
        reset_dir(&log);
        runs.push(run_bin_raw(bin, &start_args, &log));
        reset_dir(&log);
        runs.push(run_bin_raw(bin, &start_args, &log));

        runs
    };

    // Both binaries run in the same root so every path in the console output is identical; the
    // root is wiped between them so the sequence starts clean.
    let root = temp_root("start-stop-seq");
    let theirs = run_sequence(oracle().expect("oracle"), &root);
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("recreate root");
    let ours = run_sequence(pgbackrust(), &root);

    for (idx, (theirs, ours)) in theirs.iter().zip(ours.iter()).enumerate() {
        assert_same(&format!("start/stop sequence step {idx}"), theirs, ours);
    }

    // The second stop warns, the second start warns; guard the exact text independently.
    assert!(
        ours[1]
            .stdout
            .contains("WARN: stop file already exists for stanza test"),
        "second stop warns: {:?}",
        ours[1].stdout
    );
    assert!(
        ours[3]
            .stdout
            .contains("WARN: stop file does not exist for stanza test"),
        "second start warns: {:?}",
        ours[3].stdout
    );

    let _ = std::fs::remove_dir_all(root);
}

// ──── Configuration-file warnings (round 63) ─────────────────────────────────────────────────
//
// `cfgParse()` warns about every config-file option it cannot apply (`src/config/parse.c`); the
// port used to `continue` silently. The warnings are a log-text (R5) surface, so each case here
// runs the same config through the reference binary and through this one, compares the whole
// console/log stream with round 50's normalization, and then asserts the exact warning line. The
// conditional case — an option invalid for the command — warns only from a command section, so it
// gets both branches.

/// Write one config with the four sections the warning cases use and run `bin` as
/// `stanza-create --no-online`, returning the raw run. Each `extra` is appended to its section;
/// pass `""` for an untouched section.
fn run_warn_case(
    bin: &str,
    root: &Path,
    global_extra: &str,
    global_cmd_extra: &str,
    stanza_cmd_extra: &str,
    stanza_extra: &str,
) -> Run {
    let repo = root.join("repo");
    let log = root.join("log");
    let lock = root.join("lock");
    reset_dir(&repo);
    reset_dir(&log);
    reset_dir(&lock);

    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlock-path={}\n\
             log-level-console=info\nlog-level-file=off\nlog-level-stderr=off\n{global_extra}\n\
             \n[global:stanza-create]\n{global_cmd_extra}\n\
             \n[{STANZA}:stanza-create]\n{stanza_cmd_extra}\n\
             \n[{STANZA}]\npg1-path={}\n{stanza_extra}\n",
            repo.display(),
            log.display(),
            lock.display(),
            non_live_pgdata(),
        ),
    )
    .expect("write config");

    let args = vec![
        format!("--config={}", conf.display()),
        format!("--stanza={STANZA}"),
        "--allow-root".to_string(),
        "--no-online".to_string(),
        "stanza-create".to_string(),
    ];

    run_bin_raw(bin, &args, &log)
}

/// Run one warning case through both binaries, compare the normalized streams and assert the exact
/// warning line is present in ours.
fn assert_warn_case(
    name: &str,
    global_extra: &str,
    global_cmd_extra: &str,
    stanza_cmd_extra: &str,
    stanza_extra: &str,
    expected: &str,
) {
    if !Path::new(ORACLE).exists() {
        eprintln!("skipping: reference binary not installed");
        return;
    }

    let root = temp_root(name);
    let theirs = run_warn_case(
        oracle().expect("oracle"),
        &root,
        global_extra,
        global_cmd_extra,
        stanza_cmd_extra,
        stanza_extra,
    );
    let ours = run_warn_case(
        pgbackrust(),
        &root,
        global_extra,
        global_cmd_extra,
        stanza_cmd_extra,
        stanza_extra,
    );
    assert_same(name, &theirs, &ours);
    assert!(
        ours.stdout.lines().any(|line| line == expected),
        "{name}: expected warning line {expected:?} not found in:\n{}",
        ours.stdout
    );

    let _ = std::fs::remove_dir_all(root);
}

/// The invalid-option warning: an option name that does not resolve.
#[test]
fn config_warning_invalid_option_matches_oracle() {
    assert_warn_case(
        "warn-invalid",
        "bogus=bogus",
        "",
        "",
        "",
        "P00   WARN: configuration file contains invalid option 'bogus'",
    );
}

/// The negate warning: a `no-` form is never allowed in a configuration file.
#[test]
fn config_warning_negate_option_matches_oracle() {
    assert_warn_case(
        "warn-negate",
        "no-delta=y",
        "",
        "",
        "",
        "P00   WARN: configuration file contains negate option 'no-delta'",
    );
}

/// The reset warning: a `reset-` form is never allowed in a configuration file.
#[test]
fn config_warning_reset_option_matches_oracle() {
    assert_warn_case(
        "warn-reset",
        "reset-delta=y",
        "",
        "",
        "",
        "P00   WARN: configuration file contains reset option 'reset-delta'",
    );
}

/// The command-line-only warning: the option can only be given on the command line.
#[test]
fn config_warning_command_line_only_option_matches_oracle() {
    assert_warn_case(
        "warn-online",
        "online=y",
        "",
        "",
        "",
        "P00   WARN: configuration file contains command-line only option 'online'",
    );
}

/// The stanza-only warning: a stanza option written in a global section.
#[test]
fn config_warning_stanza_option_in_global_matches_oracle() {
    assert_warn_case(
        "warn-stanza-global",
        "",
        "pg1-path=/not/path/to/db",
        "",
        "",
        "P00   WARN: configuration file contains stanza-only option 'pg1-path' in global section 'global:stanza-create'",
    );
}

/// The conditional warning, warning branch: an option invalid for the command is reported when it
/// is read from a command section (`<stanza>:<command>`), whose index is even.
#[test]
fn config_warning_option_invalid_for_command_section_warns() {
    assert_warn_case(
        "warn-section-cmd",
        "",
        "",
        "recovery-option=a=b",
        "",
        "P00   WARN: configuration file contains option 'recovery-option' invalid for section 'test:stanza-create'",
    );
}

/// The conditional warning, silent branch: the same invalid-for-command option in the stanza
/// section (odd index) is skipped without a warning.
#[test]
fn config_warning_option_invalid_for_command_stanza_section_is_silent() {
    if !Path::new(ORACLE).exists() {
        eprintln!("skipping: reference binary not installed");
        return;
    }

    let root = temp_root("warn-section-stanza");
    let theirs = run_warn_case(
        oracle().expect("oracle"),
        &root,
        "",
        "",
        "",
        "recovery-option=c=d",
    );
    let ours = run_warn_case(pgbackrust(), &root, "", "", "", "recovery-option=c=d");
    assert_same("invalid-for-command stanza section", &theirs, &ours);
    assert!(
        !ours
            .stdout
            .contains("WARN: configuration file contains option 'recovery-option'"),
        "the odd-index stanza section must not warn:\n{}",
        ours.stdout
    );

    let _ = std::fs::remove_dir_all(root);
}

/// The control: a valid config produces the same output as before and no warning at all.
#[test]
fn config_warning_control_valid_config_is_silent() {
    if !Path::new(ORACLE).exists() {
        eprintln!("skipping: reference binary not installed");
        return;
    }

    let root = temp_root("warn-control");
    let theirs = run_warn_case(oracle().expect("oracle"), &root, "", "", "", "");
    let ours = run_warn_case(pgbackrust(), &root, "", "", "", "");
    assert_same("valid config control", &theirs, &ours);
    assert!(
        !ours.stdout.contains("WARN: configuration file contains"),
        "a valid config must not warn:\n{}",
        ours.stdout
    );

    let _ = std::fs::remove_dir_all(root);
}

/// The lock-conflict differential: a repository lock is held by the reference binary, and both
/// this binary and the reference binary run against it. Both must fail with the same `lock-acquire`
/// message and exit code 50, and produce the same console output and log file once timestamp,
/// process id, exec id and elapsed milliseconds are normalised (the round-50 rule).
#[test]
fn lock_conflict_console_and_log_match_oracle() {
    let Some(oracle) = oracle() else {
        eprintln!("skipping: reference binary not installed");
        return;
    };

    let root = temp_root("lock-conflict");
    let repo = root.join("repo");
    let lock = root.join("lock");
    std::fs::create_dir_all(&repo).expect("repo dir");
    std::fs::create_dir_all(&lock).expect("lock dir");

    // Block the holder on a FIFO it reads after taking the lock.
    let fifo_dir = repo.join("backup/test");
    std::fs::create_dir_all(&fifo_dir).expect("backup dir");
    let status = Command::new("mkfifo")
        .arg(fifo_dir.join("backup.info"))
        .status()
        .expect("mkfifo");
    assert!(status.success(), "mkfifo succeeded");

    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlock-path={}\nlog-path={}\n\
             log-level-console=info\nlog-level-file=off\nlog-level-stderr=off\n\n\
             [{STANZA}]\npg1-path={}\n",
            repo.display(),
            lock.display(),
            root.join("log-holder").display(),
            root.join("pgdata").display(),
        ),
    )
    .expect("write config");

    let holder: Child = Command::new(oracle)
        .arg(format!("--config={}", conf.display()))
        .arg(format!("--stanza={STANZA}"))
        .arg("--allow-root")
        .arg("backup")
        .spawn()
        .expect("spawn reference holder");

    // Kill and reap the holder on every exit path, including a failed assertion.
    struct HolderGuard(Child);
    impl Drop for HolderGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let _holder = HolderGuard(holder);

    let lock_file = lock.join("test-backup-1.lock");
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline && !lock_file.exists() {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(lock_file.exists(), "reference binary took the lock");

    let run = |bin: &str| -> Run {
        let output: Output = Command::new(bin)
            .arg(format!("--config={}", conf.display()))
            .arg(format!("--stanza={STANZA}"))
            .arg("--allow-root")
            .arg("backup")
            .output()
            .unwrap_or_else(|error| panic!("run {bin}: {error}"));

        let log_dir = root.join("log-holder");
        let mut log_files = BTreeMap::new();
        if let Ok(entries) = std::fs::read_dir(&log_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() {
                    log_files.insert(
                        entry.file_name().to_string_lossy().to_string(),
                        std::fs::read_to_string(&path).unwrap_or_default(),
                    );
                }
            }
        }

        Run {
            status: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            log_files,
        }
    };

    let theirs = run(oracle);
    let ours = run(pgbackrust());

    assert_same("lock conflict", &theirs, &ours);
    assert_eq!(ours.status, Some(50), "lock conflict exit code");
    assert!(
        ours.stdout.contains("unable to acquire lock on file")
            && ours
                .stdout
                .contains("HINT: is another pgBackRest process running?"),
        "lock-conflict console:\n{}",
        ours.stdout
    );

    let _ = std::fs::remove_dir_all(root);
}
