//! Process-level differential tests for the repository inspection commands
//! (`repo-ls`, `repo-get`, `repo-rm`) and for the binary's shared error handler.
//!
//! These tests drive the real `pgbackrust` binary and the reference pgBackRest binary on the same
//! invocation and compare the observable bytes. That is the only way to test the dispatcher in
//! `main.rs` (the failure prefix) and the exact stdout of the commands; the crate-level tests
//! cover the command bodies in isolation (see `crate-command`).
//!
//! The reference binary is `/root/.hermes/tools/pgbackrest-oracle-65a32af7`. A test that needs a
//! live PostgreSQL cluster reads `PGBR_PGDATA` / `PGBR_PGPORT` the way the rest of the suite does
//! and skips when the reference binary is absent.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const STANZA: &str = "test";
const ORACLE: &str = "/root/.hermes/tools/pgbackrest-oracle-65a32af7";
const CIPHER_PASS: &str = "SOb5SRNoVLdVRtr2K3lr/oDmocARh2c+SObK6H8CtFY=";

fn oracle() -> Option<&'static str> {
    Path::new(ORACLE).exists().then_some(ORACLE)
}

fn pgbackrust() -> &'static str {
    env!("CARGO_BIN_EXE_pgbackrust")
}

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-repo-{name}-{}-{}",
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

/// The data directory of the fixture cluster (`PGBR_PGDATA`), defaulting to the frozen copy.
fn pgdata() -> String {
    std::env::var("PGBR_PGDATA").unwrap_or_default()
}

/// The port of the fixture cluster (`PGBR_PGPORT`, else the cluster's postmaster.pid).
fn pgport() -> String {
    if let Ok(port) = std::env::var("PGBR_PGPORT") {
        if !port.is_empty() {
            return port;
        }
    }
    std::fs::read_to_string(format!("{}/postmaster.pid", pgdata()))
        .ok()
        .and_then(|text| {
            text.lines()
                .nth(3)
                .and_then(|port| port.trim().parse::<u16>().ok())
        })
        .map(|port| port.to_string())
        .unwrap_or_else(|| "5432".to_string())
}

fn os_user() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "postgres".to_string())
}

/// Write a config with `repo1-path`, `log-path` and a per-test `lock-path`, errors to stderr only
/// so a differential can compare them without a competing console stream.
///
/// The lock path is per `root` on purpose: `stanza-create` takes `<lock-path>/<stanza>-stanza-create.lock`,
/// and two tests in this binary run `stanza-create` in parallel. Without an isolated lock path they
/// race on the default `/tmp/pgbackrest` lock and one of the two binaries fails `lock-acquire` (50)
/// whenever the canary binary loses the race (observed when another test target runs first).
fn write_conf(root: &Path, repo: &Path, extra: &str) -> PathBuf {
    let log = root.join("log");
    std::fs::create_dir_all(&log).expect("log dir");
    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlock-path={}\n\
             log-level-console=off\nlog-level-file=off\nlog-level-stderr=error\n{extra}\n",
            repo.display(),
            log.display(),
            root.join("lock").display(),
        ),
    )
    .expect("write config");
    conf
}

fn run(bin: &str, args: &[&str]) -> Output {
    Command::new(bin)
        .args(args)
        .output()
        .unwrap_or_else(|error| panic!("run {bin} {args:?}: {error}"))
}

/// Build a small repository tree that exercises files, a path and a symlink.
fn build_repo(repo: &Path) {
    let stanza = repo.join("backup").join(STANZA);
    std::fs::create_dir_all(stanza.join("20240101-000000F").join("pg_data")).expect("backup dirs");
    std::fs::write(stanza.join("backup.info"), b"[backrest]\n").expect("backup.info");
    std::fs::write(
        stanza
            .join("20240101-000000F")
            .join("pg_data")
            .join("PG_VERSION"),
        b"16\n",
    )
    .expect("pg version");
    std::fs::write(stanza.join("aaa"), b"TESTDATA").expect("aaa");
    std::fs::create_dir_all(stanza.join("bbb")).expect("bbb");
    std::fs::write(stanza.join("bbb").join("ccc"), b"TESTDATA2").expect("ccc");
    std::os::unix::fs::symlink("bbb", stanza.join("link")).expect("symlink");
}

/// Collect every path under `root`, relative and sorted, so two repository trees compare.
fn tree(root: &Path) -> Vec<String> {
    fn walk(root: &Path, current: &Path, out: &mut Vec<String>) {
        let mut children: Vec<_> = std::fs::read_dir(current)
            .expect("read dir")
            .map(|entry| entry.expect("entry").path())
            .collect();
        children.sort();
        for child in children {
            out.push(
                child
                    .strip_prefix(root)
                    .expect("below root")
                    .to_string_lossy()
                    .to_string(),
            );
            if child.is_dir() {
                walk(root, &child, out);
            }
        }
    }

    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

fn copy_tree(source: &Path, destination: &Path) {
    for entry in std::fs::read_dir(source).expect("read source") {
        let entry = entry.expect("entry");
        let target = destination.join(entry.file_name());
        let file_type = entry.file_type().expect("file type");
        if file_type.is_dir() {
            std::fs::create_dir_all(&target).expect("mkdir");
            copy_tree(&entry.path(), &target);
        } else if file_type.is_symlink() {
            let link = std::fs::read_link(entry.path()).expect("readlink");
            std::os::unix::fs::symlink(link, target).expect("symlink");
        } else {
            std::fs::copy(entry.path(), target).expect("copy file");
        }
    }
}

/// `repo-ls`, `repo-get` and `repo-rm` agree with the reference binary on a hand-built repository
/// that neither binary wrote.
#[test]
fn repo_ls_get_rm_match_oracle_on_shared_repo() {
    let Some(oracle) = oracle() else {
        eprintln!("skipping: reference binary not installed");
        return;
    };

    let root = temp_root("shared");
    let repo = root.join("repo");
    build_repo(&repo);
    let conf = write_conf(&root, &repo, "");
    let conf_str = conf.to_str().unwrap().to_string();
    let stanza_path = format!("backup/{STANZA}");

    let base = [
        "--config".to_string(),
        conf_str.clone(),
        "--stanza=test".to_string(),
        "--allow-root".to_string(),
    ];

    let commands: Vec<Vec<String>> = vec![
        vec!["repo-ls".into(), stanza_path.clone()],
        vec![
            "--output=json".into(),
            "repo-ls".into(),
            stanza_path.clone(),
        ],
        vec![
            "--output=json".into(),
            "--recurse".into(),
            "--sort=asc".into(),
            "repo-ls".into(),
            stanza_path.clone(),
        ],
        vec![
            "--filter=^aaa$".into(),
            "repo-ls".into(),
            stanza_path.clone(),
        ],
        vec![
            "--output=json".into(),
            "repo-ls".into(),
            format!("{stanza_path}/aaa"),
        ],
        vec!["repo-get".into(), format!("{stanza_path}/aaa")],
    ];

    for command in commands {
        let args: Vec<String> = base
            .iter()
            .cloned()
            .chain(command.iter().cloned())
            .collect();
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let ours = run(pgbackrust(), &arg_refs);
        let theirs = run(oracle, &arg_refs);
        assert_eq!(
            ours.status.code(),
            theirs.status.code(),
            "exit for {args:?}"
        );
        assert_eq!(ours.stdout, theirs.stdout, "stdout for {args:?}");
        assert_eq!(ours.stderr, theirs.stderr, "stderr for {args:?}");
    }

    // repo-rm mutates, so each binary gets its own copy and the resulting trees are compared.
    let ours_repo = root.join("rm-ours");
    let theirs_repo = root.join("rm-oracle");
    std::fs::create_dir_all(&ours_repo).expect("rm ours");
    std::fs::create_dir_all(&theirs_repo).expect("rm oracle");
    copy_tree(&repo, &ours_repo);
    copy_tree(&repo, &theirs_repo);
    let ours_conf = write_conf(&root.join("rm-ours-conf"), &ours_repo, "");
    let theirs_conf = write_conf(&root.join("rm-oracle-conf"), &theirs_repo, "");

    // Removing a non-empty path without `--recurse` is refused identically.
    for (bin, conf) in [(pgbackrust(), &ours_conf), (oracle, &theirs_conf)] {
        let args = [
            "--config",
            conf.to_str().unwrap(),
            "--stanza=test",
            "--allow-root",
            "repo-rm",
            &format!("backup/{STANZA}/bbb"),
        ];
        let out = run(bin, &args);
        assert_eq!(out.status.code(), Some(31), "non-empty rm without recurse");
        assert!(out.stderr.starts_with(b"ERROR: [031]: "), "refusal message");
    }

    for rm_path in ["aaa", "bbb"] {
        let ours_args = [
            "--config",
            ours_conf.to_str().unwrap(),
            "--stanza=test",
            "--allow-root",
            "--recurse",
            "repo-rm",
            &format!("backup/{STANZA}/{rm_path}"),
        ];
        let theirs_args = [
            "--config",
            theirs_conf.to_str().unwrap(),
            "--stanza=test",
            "--allow-root",
            "--recurse",
            "repo-rm",
            &format!("backup/{STANZA}/{rm_path}"),
        ];
        let ours = run(pgbackrust(), &ours_args);
        let theirs = run(oracle, &theirs_args);
        assert_eq!(
            ours.status.code(),
            theirs.status.code(),
            "repo-rm {rm_path}"
        );
        assert_eq!(ours.stdout, theirs.stdout, "repo-rm {rm_path} confirmation");
        assert_eq!(ours.stderr, theirs.stderr, "repo-rm {rm_path} refusal");
        assert_eq!(
            tree(&ours_repo),
            tree(&theirs_repo),
            "tree after rm {rm_path}"
        );
    }

    // repo-rm on a missing path succeeds silently on both.
    for (bin, conf) in [(pgbackrust(), &ours_conf), (oracle, &theirs_conf)] {
        let args = [
            "--config",
            conf.to_str().unwrap(),
            "--stanza=test",
            "--allow-root",
            "repo-rm",
            &format!("backup/{STANZA}/missing"),
        ];
        let out = run(bin, &args);
        assert_eq!(out.status.code(), Some(0), "missing rm exit");
        assert!(
            out.stdout.is_empty() && out.stderr.is_empty(),
            "missing rm output"
        );
    }
}

/// The console differential: three failure classes, stderr compared byte for byte with the exit
/// status. The 058 mismatch is the exact failure that exposed the missing prefix
/// (`ERROR: version ...` versus `ERROR: [058]: version ...`).
#[test]
fn console_stderr_differential() {
    let Some(oracle) = oracle() else {
        eprintln!("skipping: reference binary not installed");
        return;
    };

    let root = temp_root("stderr");
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).expect("repo");
    let conf = write_conf(&root, &repo, "");
    let conf_str = conf.to_str().unwrap().to_string();

    // 1. A missing info file (055). 2. Bad option value, an invalid filter (029). 3. A missing
    //    argument (043).
    let cases: Vec<Vec<String>> = vec![
        vec!["repo-get".into(), format!("backup/{STANZA}/backup.info")],
        vec!["repo-ls".into(), "--filter=[".into()],
        vec!["repo-get".into()],
    ];
    for case in cases {
        let mut args = vec![
            "--config".to_string(),
            conf_str.clone(),
            "--stanza=test".to_string(),
            "--allow-root".to_string(),
        ];
        args.extend(case.iter().cloned());
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let ours = run(pgbackrust(), &arg_refs);
        let theirs = run(oracle, &arg_refs);
        assert_eq!(
            ours.status.code(),
            theirs.status.code(),
            "exit for {args:?}"
        );
        assert_eq!(ours.stderr, theirs.stderr, "stderr for {args:?}");
    }

    // The 058 cluster mismatch: `pg-path` reads one cluster while `pg-port` reaches another.
    // Needs both clusters, so only run when the configured path exists.
    let configured = pgdata();
    if Path::new(&configured).exists() {
        let mismatch_conf = write_conf(
            &root.join("mismatch"),
            &repo,
            &format!(
                "\n[{STANZA}]\npg1-path={configured}\npg1-port=5432\npg1-socket-path=/var/run/postgresql\n\
                 pg1-user={}\n",
                os_user()
            ),
        );
        let args = [
            "--config",
            mismatch_conf.to_str().unwrap(),
            "--stanza=test",
            "--allow-root",
            "stanza-create",
        ];
        let ours = run(pgbackrust(), &args);
        let theirs = run(oracle, &args);
        assert_eq!(ours.status.code(), theirs.status.code(), "058 exit");
        assert_eq!(ours.stderr, theirs.stderr, "058 stderr");
        assert_eq!(ours.status.code(), Some(58), "058 status");
    }
}

/// An unsupported command is rejected by the shared dispatcher with the upstream code, so a
/// command added later cannot ship without it. The failure from a command added *this* round
/// (`repo-get`, code 055) proves the same handler prints real command errors.
#[test]
fn shared_dispatcher_reports_error_code() {
    let root = temp_root("dispatch");
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).expect("repo");
    let conf = write_conf(&root, &repo, "");
    let conf_str = conf.to_str().unwrap();

    // An unhandled but valid command goes through the one failure path.
    let unsupported = run(
        pgbackrust(),
        &[
            "--config",
            conf_str,
            "--stanza=test",
            "--allow-root",
            "stanza-rekey",
        ],
    );
    assert_eq!(unsupported.status.code(), Some(48));
    assert_eq!(
        String::from_utf8_lossy(&unsupported.stderr),
        "ERROR: [048]: invalid command 'stanza-rekey'\n"
    );

    // A command added this round reports its own error through the same handler.
    let missing = run(
        pgbackrust(),
        &[
            "--config",
            conf_str,
            "--stanza=test",
            "--allow-root",
            "repo-get",
            &format!("backup/{STANZA}/missing"),
        ],
    );
    assert_eq!(missing.status.code(), Some(55));
    assert!(
        String::from_utf8_lossy(&missing.stderr).starts_with("ERROR: [055]: "),
        "repo-get must carry its code: {}",
        String::from_utf8_lossy(&missing.stderr)
    );
}

/// `repo-ls`/`repo-get`/`repo-rm` read a repository written by this binary. Opt in with
/// `PGBR_VERIFY_ORACLE=1`; needs the frozen cluster.
#[test]
fn repo_commands_read_our_repository() {
    if std::env::var("PGBR_VERIFY_ORACLE").is_err() {
        eprintln!("skipping: set PGBR_VERIFY_ORACLE=1 to run the our-repository differential");
        return;
    }
    let Some(oracle) = oracle() else {
        panic!(
            "PGBR_VERIFY_ORACLE is set but the reference binary is missing at \
             /root/.hermes/tools/pgbackrest-oracle-65a32af7"
        );
    };
    let pg = pgdata();
    assert!(
        !pg.is_empty() && Path::new(&pg).join("global/pg_control").exists(),
        "PGBR_VERIFY_ORACLE is set but PGBR_PGDATA does not point at a PostgreSQL data directory"
    );

    let root = temp_root("our-repo");
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).expect("repo");
    let conf = write_conf(
        &root,
        &repo,
        &format!(
            "\n[{STANZA}]\npg1-path={}\npg1-port={}\npg1-socket-path=/var/run/postgresql\npg1-user={}\n",
            pgdata(),
            pgport(),
            os_user()
        ),
    );
    let conf_str = conf.to_str().unwrap().to_string();
    let base = vec![
        "--config".to_string(),
        conf_str,
        "--stanza=test".to_string(),
        "--allow-root".to_string(),
    ];

    // This binary writes the repository.
    let mut stanza_create = base.clone();
    stanza_create.push("stanza-create".to_string());
    let refs: Vec<&str> = stanza_create.iter().map(String::as_str).collect();
    assert_eq!(run(pgbackrust(), &refs).status.code(), Some(0));
    let mut backup = base.clone();
    backup.extend([
        "--type=full".to_string(),
        "--no-archive-check".to_string(),
        "backup".to_string(),
    ]);
    let refs: Vec<&str> = backup.iter().map(String::as_str).collect();
    assert_eq!(run(pgbackrust(), &refs).status.code(), Some(0));

    let label = std::fs::read_link(repo.join("backup").join(STANZA).join("latest"))
        .expect("latest link")
        .to_string_lossy()
        .to_string();

    // The reference binary reads it, and this binary agrees with it.
    for extra in [
        vec!["repo-ls".to_string(), format!("backup/{STANZA}")],
        vec![
            "--output=json".to_string(),
            "repo-ls".to_string(),
            format!("backup/{STANZA}/{label}"),
        ],
        vec![
            "repo-get".to_string(),
            format!("backup/{STANZA}/backup.info"),
        ],
        vec![
            "repo-get".to_string(),
            format!("backup/{STANZA}/{label}/backup.manifest"),
        ],
        vec![
            "repo-get".to_string(),
            format!("backup/{STANZA}/{label}/pg_data/PG_VERSION.gz"),
        ],
    ] {
        let mut args = base.clone();
        args.extend(extra.iter().cloned());
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let ours = run(pgbackrust(), &refs);
        let theirs = run(oracle, &refs);
        assert_eq!(
            ours.status.code(),
            theirs.status.code(),
            "exit for {args:?}"
        );
        assert_eq!(ours.stdout, theirs.stdout, "stdout for {args:?}");
    }
}

/// `repo-get` reads a compressed object (stored bytes, matching upstream) and an encrypted
/// repository written by the reference binary. Opt in with `PGBR_ENCRYPTED_ORACLE=1`; needs the
/// frozen cluster.
#[test]
fn repo_get_compressed_and_encrypted() {
    if std::env::var("PGBR_ENCRYPTED_ORACLE").is_err() {
        eprintln!(
            "skipping: set PGBR_ENCRYPTED_ORACLE=1 to run the encrypted repository differential"
        );
        return;
    }
    let Some(oracle) = oracle() else {
        panic!(
            "PGBR_ENCRYPTED_ORACLE is set but the reference binary is missing at \
             /root/.hermes/tools/pgbackrest-oracle-65a32af7"
        );
    };
    let pg = pgdata();
    assert!(
        !pg.is_empty() && Path::new(&pg).join("global/pg_control").exists(),
        "PGBR_ENCRYPTED_ORACLE is set but PGBR_PGDATA does not point at a PostgreSQL data directory"
    );

    let root = temp_root("encrypted");
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).expect("repo");
    let log = root.join("log");
    std::fs::create_dir_all(&log).expect("log");
    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nrepo1-cipher-type=aes-256-cbc\nrepo1-cipher-pass={CIPHER_PASS}\n\
             log-path={}\nlog-level-console=off\nlog-level-file=off\nlog-level-stderr=error\n\n\
             [{STANZA}]\npg1-path={}\npg1-port={}\npg1-socket-path=/var/run/postgresql\npg1-user={}\n",
            repo.display(),
            log.display(),
            pgdata(),
            pgport(),
            os_user(),
        ),
    )
    .expect("write config");

    let conf_str = conf.to_str().unwrap().to_string();
    let base = [
        "--config".to_string(),
        conf_str.clone(),
        "--stanza=test".to_string(),
        "--allow-root".to_string(),
    ];

    // The reference binary writes the encrypted repository.
    let mk = |extra: &[&str]| -> Vec<String> {
        base.iter()
            .cloned()
            .chain(extra.iter().map(|s| (*s).to_string()))
            .collect()
    };
    let sc = mk(&["stanza-create"]);
    let sc_refs: Vec<&str> = sc.iter().map(String::as_str).collect();
    assert_eq!(
        run(oracle, &sc_refs).status.code(),
        Some(0),
        "stanza-create"
    );
    let bk = mk(&["--type=full", "--no-archive-check", "backup"]);
    let bk_refs: Vec<&str> = bk.iter().map(String::as_str).collect();
    assert_eq!(run(oracle, &bk_refs).status.code(), Some(0), "backup");

    let label = std::fs::read_link(repo.join("backup").join(STANZA).join("latest"))
        .expect("latest link")
        .to_string_lossy()
        .to_string();

    let files = [
        "backup.info".to_string(),
        format!("{label}/backup.manifest"),
        format!("{label}/pg_data/PG_VERSION.gz"),
        format!("{label}/pg_data/global/pg_control"),
        format!("backup.history/2026/{label}.manifest.gz"),
    ];
    for file in files {
        let relative = format!("backup/{STANZA}/{file}");
        let mut args = base.to_vec();
        args.push("repo-get".to_string());
        args.push(relative.clone());
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let ours = run(pgbackrust(), &arg_refs);
        let theirs = run(oracle, &arg_refs);
        assert_eq!(
            ours.status.code(),
            theirs.status.code(),
            "exit for {relative}"
        );
        assert_eq!(ours.stdout, theirs.stdout, "repo-get stdout for {relative}");
    }
}
