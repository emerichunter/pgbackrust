//! Byte-for-byte differential for the `help` command against the reference pgBackRest binary.
//!
//! The reference binary for this round is the one built from the same upstream commit as the
//! ported configuration snapshot (`8a4119022064`, "Add per-repository GCS KMS key option"): the
//! option set, the default values and the help text all come from that declaration, so the oracle
//! must be at that commit or the comparison measures drift rather than rendering. The binary is
//! looked up at `PGBR_HELP_ORACLE`, then at the pinned symlink; when it is absent the fixture
//! comparison still runs.
//!
//! Both binaries are run with `argv[0]` set to `./pgbackrest`, because the `--cmd` default is the
//! executable path — the same relative path is what makes that field comparable without
//! normalising anything.

use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

const PINNED_ORACLE: &str = "/root/.hermes/tools/pgbackrest-oracle-8a411902";

fn pgbackrust() -> &'static str {
    env!("CARGO_BIN_EXE_pgbackrust")
}

fn oracle() -> Option<String> {
    if let Ok(path) = std::env::var("PGBR_HELP_ORACLE") {
        if Path::new(&path).exists() {
            return Some(path);
        }
    }
    Path::new(PINNED_ORACLE)
        .exists()
        .then(|| PINNED_ORACLE.to_string())
}

/// Run `bin` with `argv[0] = ./pgbackrest` and capture its streams.
fn run_help(bin: &str, args: &[&str]) -> (Option<i32>, String, String) {
    let output = Command::new(bin)
        .arg0("./pgbackrest")
        .args(args)
        .output()
        .unwrap_or_else(|error| panic!("run {bin} {args:?}: {error}"));

    (
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn fixture(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

/// The rendering differential: our help and the oracle's for the same invocation, stdout compared
/// byte for byte.
#[test]
fn help_matches_oracle_byte_for_byte() {
    let Some(oracle) = oracle() else {
        eprintln!("skipping live differential: oracle missing at {PINNED_ORACLE}");
        return;
    };

    // The global help and a representative command with many options and one with few.
    for args in [
        &["help"][..],
        &["help", "backup"][..],
        &["help", "repo-ls"][..],
        &["help", "restore"][..],
        &["help", "archive-push"][..],
        &["help", "backup", "buffer-size"][..],
        &["help", "backup", "repo-retention-archive"][..],
        &["help", "archive-push", "repo1-s3-host"][..],
        &["version"][..],
        &["version", "--output=num"][..],
    ] {
        let (ours_rc, ours_out, ours_err) = run_help(pgbackrust(), args);
        let (theirs_rc, theirs_out, theirs_err) = run_help(&oracle, args);

        assert_eq!(
            ours_rc, theirs_rc,
            "exit code for {args:?}\nours stderr:\n{ours_err}\ntheirs stderr:\n{theirs_err}"
        );
        assert_eq!(
            ours_out, theirs_out,
            "stdout for {args:?}\nours:\n{ours_out}\ntheirs:\n{theirs_out}"
        );
        assert_eq!(
            ours_err, theirs_err,
            "stderr for {args:?}\nours:\n{ours_err}\ntheirs:\n{theirs_err}"
        );
    }
}

/// The error cases: an unsupported command name and an unsupported output format, each with
/// upstream's message and exit status, compared against the oracle's console stream.
#[test]
fn help_errors_match_oracle() {
    let Some(oracle) = oracle() else {
        eprintln!("skipping error differential: oracle missing at {PINNED_ORACLE}");
        return;
    };

    for args in [
        &["help", "bogus"][..],
        &["help", "--bogus"][..],
        &["help", "--output=text"][..],
        &["help", "backup", "--output=json"][..],
        &["version", "--output=bogus"][..],
    ] {
        let (ours_rc, ours_out, ours_err) = run_help(pgbackrust(), args);
        let (theirs_rc, theirs_out, theirs_err) = run_help(&oracle, args);

        assert_eq!(
            ours_rc, theirs_rc,
            "exit code for {args:?}\nours stderr:\n{ours_err}\ntheirs stderr:\n{theirs_err}"
        );
        assert_eq!(
            ours_out, theirs_out,
            "stdout for {args:?}\nours:\n{ours_out}\ntheirs:\n{theirs_out}"
        );
        assert_eq!(
            ours_err, theirs_err,
            "stderr for {args:?}\nours:\n{ours_err}\ntheirs:\n{theirs_err}"
        );
    }
}

/// The committed fixtures: the reference binary's output for the global help, a command with many
/// options, a command with few, and an option reference. These pin the exact bytes (including the
/// type/default column alignment) without an oracle present.
#[test]
fn help_matches_committed_fixtures() {
    let cases = [
        ("help-general.txt", &["help"][..]),
        ("help-backup.txt", &["help", "backup"][..]),
        ("help-repo-ls.txt", &["help", "repo-ls"][..]),
        ("help-backup-force.txt", &["help", "backup", "force"][..]),
    ];

    for (file, args) in cases {
        let (rc, stdout, stderr) = run_help(pgbackrust(), args);
        assert_eq!(rc, Some(0), "{file}: exit code (stderr: {stderr})");
        assert_eq!(
            stdout,
            fixture(file),
            "{file}: stdout must match the committed fixture"
        );
    }
}
