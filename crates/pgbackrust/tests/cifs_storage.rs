//! CIFS storage driver differential against the reference binary.
//!
//! Upstream's CIFS driver is the POSIX driver with the `cifs` type id and the link and path-sync
//! features disabled (`src/storage/cifs/storage.c`, `helper.c`). This test drives both this
//! binary and `pgbackrest-oracle-8a411902` against the same local repository declared
//! `repo-type=cifs` on a command that exercises the driver (`repo-ls`) and compares the console
//! and log output with round 50's rule: only the timestamp, the process id, the exec id and the
//! elapsed milliseconds are normalised.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const STANZA: &str = "test";
const ORACLE: &str = "/root/.hermes/tools/pgbackrest-oracle-8a411902";

fn oracle() -> Option<&'static str> {
    Path::new(ORACLE).exists().then_some(ORACLE)
}

fn pgbackrust() -> &'static str {
    env!("CARGO_BIN_EXE_pgbackrust")
}

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-cifs-{name}-{}-{}",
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

#[derive(Debug)]
struct Run {
    status: Option<i32>,
    stdout: String,
    stderr: String,
    log_files: BTreeMap<String, String>,
}

fn run_bin(bin: &str, args: &[String], log: &Path) -> Run {
    if log.exists() {
        std::fs::remove_dir_all(log).expect("clear log dir");
    }
    std::fs::create_dir_all(log).expect("create log dir");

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

fn is_digits(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(u8::is_ascii_digit)
}

/// Normalize only: timestamp, process id, exec id and elapsed milliseconds (round 50's rule).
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

    assert_eq!(
        normalize(&ours.stdout).lines().collect::<Vec<_>>(),
        normalize(&theirs.stdout).lines().collect::<Vec<_>>(),
        "{label}: console stdout differs\nours:\n{}\ntheirs:\n{}",
        normalize(&ours.stdout),
        normalize(&theirs.stdout)
    );
    assert_eq!(
        normalize(&ours.stderr).lines().collect::<Vec<_>>(),
        normalize(&theirs.stderr).lines().collect::<Vec<_>>(),
        "{label}: console stderr differs"
    );

    assert_eq!(
        ours.log_files.keys().collect::<Vec<_>>(),
        theirs.log_files.keys().collect::<Vec<_>>(),
        "{label}: log file names differ"
    );
    for (name, theirs_text) in &theirs.log_files {
        let ours_text = &ours.log_files[name];
        assert_eq!(
            normalize(ours_text).lines().collect::<Vec<_>>(),
            normalize(theirs_text).lines().collect::<Vec<_>>(),
            "{label}: log file {name} differs"
        );
    }
}

/// `repo-ls` over a `repo-type=cifs` repository agrees with the reference binary on console and
/// log output, for a directory, a file, JSON and a recursive listing.
#[test]
fn repo_ls_cifs_matches_oracle() {
    let Some(oracle) = oracle() else {
        eprintln!("skipping: reference binary not installed");
        return;
    };

    let root = temp_root("diff");
    let repo = root.join("repo");
    let log = root.join("log");
    std::fs::create_dir_all(repo.join("backup").join(STANZA).join("bbb")).expect("repo dirs");
    std::fs::write(repo.join("backup").join(STANZA).join("aaa"), b"hello\n").expect("aaa");
    std::fs::write(
        repo.join("backup").join(STANZA).join("bbb").join("ccc"),
        b"world\n",
    )
    .expect("ccc");

    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nrepo1-type=cifs\nlog-path={}\n\
             log-level-console=info\nlog-level-file=info\nlog-level-stderr=error\n",
            repo.display(),
            log.display(),
        ),
    )
    .expect("write config");

    let base = [
        format!("--config={}", conf.display()),
        format!("--stanza={STANZA}"),
        "--allow-root".to_string(),
    ];
    let path = format!("backup/{STANZA}");
    let commands: Vec<Vec<String>> = vec![
        vec!["repo-ls".into(), path.clone()],
        vec!["--output=json".into(), "repo-ls".into(), path.clone()],
        vec![
            "--output=json".into(),
            "--recurse".into(),
            "--sort=asc".into(),
            "repo-ls".into(),
            path.clone(),
        ],
        vec!["repo-ls".into(), format!("{path}/aaa")],
        vec![
            "--output=json".into(),
            "repo-ls".into(),
            format!("{path}/aaa"),
        ],
    ];

    for command in commands {
        let args: Vec<String> = base
            .iter()
            .cloned()
            .chain(command.iter().cloned())
            .collect();
        let theirs = run_bin(oracle, &args, &log);
        let ours = run_bin(pgbackrust(), &args, &log);
        assert_same(&format!("repo-ls cifs {command:?}"), &theirs, &ours);
    }

    // The cifs driver disables directory fsyncs, so no log file is produced for repo-ls
    // (`log-file: false`); assert that explicitly rather than letting an empty set hide a change.
    let args: Vec<String> = base
        .iter()
        .cloned()
        .chain(["--output=json".into(), "repo-ls".into(), path])
        .collect();
    let ours = run_bin(pgbackrust(), &args, &log);
    assert_eq!(ours.status, Some(0));
    assert!(
        ours.log_files.is_empty(),
        "repo-ls has log-file=false, so no log file is expected: {:?}",
        ours.log_files.keys().collect::<Vec<_>>()
    );

    let _ = std::fs::remove_dir_all(root);
}
