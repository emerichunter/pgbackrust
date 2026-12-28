//! Oracle differential: the page checksum wiring must record the same error structure as the
//! reference binary for a deliberately corrupted relation page.
//!
//! The reference binary reads `pg_control` and requires `pg1-path` to equal the cluster's
//! `data_directory`, so the fixture is the live `PGBR_PGDATA` itself with one extra relation file
//! dropped in for the duration of the test (removed by a drop guard, even on panic). The file has
//! no catalog entry, so the running server never reads it. Both this port and the reference binary
//! back up the same fixture and their manifests' page checksum fields must agree file for file.
//!
//! Opt in with `PGBR_VERIFY_ORACLE=1`; skipped when the reference binary or the fixture cluster is
//! absent.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate_command::backup::cmd_backup;
use crate_command::stanza::{RepoCipher, pg_control_from_path, stanza_create_repo};
use crate_info::manifest::{manifest_load, manifest_path_pg};

const ORACLE: &str = "/root/.hermes/tools/pgbackrest-oracle-65a32af7";
const STANZA: &str = "test";
const REPO_FORMAT: u32 = 5;
/// A relation page injected into PGDATA for the test duration, past the highest relation OID so it
/// cannot collide with an existing file. One page, bad checksum.
const CORRUPT_PG: &str = "base/1/999999";
const PAGE_SIZE: usize = 8192;

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-checksum-oracle-{name}-{}-{}",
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

/// A single-page relation whose `pd_upper` is non-zero (so it is not skipped as an all-zero page)
/// and whose `pd_checksum` is zero (so it cannot match `pg_page_checksum`).
fn corrupt_relation() -> Vec<u8> {
    let mut page = vec![0u8; PAGE_SIZE];
    page[14..16].copy_from_slice(&0xFEu16.to_ne_bytes());
    page
}

/// Removes the injected relation file when the test ends, including on panic.
struct InjectedRelation {
    path: PathBuf,
}

impl Drop for InjectedRelation {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// The per-file page checksum fields, keyed by manifest name: `(checksum_page, error_list)`.
fn checksum_fields(bytes: &[u8]) -> std::collections::BTreeMap<String, (bool, Option<String>)> {
    let manifest = manifest_load(bytes).expect("manifest must parse");
    let mut out = std::collections::BTreeMap::new();
    for idx in 0..manifest.file_total() {
        let file = manifest.file(idx as u32);
        out.insert(
            manifest_path_pg(&file.name).log_text().to_string(),
            (
                file.checksum_page,
                file.checksum_page_error_list
                    .as_ref()
                    .map(|s| s.log_text().to_string()),
            ),
        );
    }
    out
}

fn latest_label(repo: &Path) -> String {
    std::fs::read_link(repo.join("backup").join(STANZA).join("latest"))
        .expect("latest symlink")
        .to_string_lossy()
        .to_string()
}

/// Write a config pointing at `repo` and `pg_path`, with console logging off.
fn write_conf(root: &Path, name: &str, repo: &Path, pg_path: &str) -> PathBuf {
    let conf = root.join(name);
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlog-level-console=off\n\n\
             [{STANZA}]\npg1-path={pg_path}\npg1-port={}\npg1-socket-path=/var/run/postgresql\npg1-user={}\n",
            repo.display(),
            root.join(format!("{name}-log")).display(),
            pgport(),
            os_user(),
        ),
    )
    .expect("write config");
    conf
}

#[test]
fn page_checksum_error_matches_the_oracle() {
    if std::env::var("PGBR_VERIFY_ORACLE").is_err() {
        eprintln!(
            "skipping: set PGBR_VERIFY_ORACLE=1 to run the page checksum oracle differential"
        );
        return;
    }
    assert!(
        Path::new(ORACLE).exists(),
        "PGBR_VERIFY_ORACLE is set but the reference binary is missing at {ORACLE}"
    );
    let pg = PathBuf::from(pgdata());
    assert!(
        !pg.as_os_str().is_empty() && pg.join("global/pg_control").exists(),
        "PGBR_VERIFY_ORACLE is set but PGBR_PGDATA does not point at a PostgreSQL data directory"
    );
    let pg_path = pg.to_string_lossy().to_string();

    // Inject the corrupt relation for the duration of the test.
    let injected_path = pg.join(CORRUPT_PG);
    std::fs::create_dir_all(injected_path.parent().expect("relation parent"))
        .expect("relation dir");
    std::fs::write(&injected_path, corrupt_relation()).expect("write corrupt relation");
    let _guard = InjectedRelation {
        path: injected_path,
    };

    let root = temp_root("run");

    // ── this port's backup ───────────────────────────────────────────────────
    let our_repo = root.join("our-repo");
    std::fs::create_dir_all(&our_repo).expect("our repo");
    let control = pg_control_from_path(&pg_path).expect("read pg_control");
    stanza_create_repo(
        STANZA,
        &control,
        "repo1",
        our_repo.to_str().unwrap(),
        REPO_FORMAT,
        0,
        &RepoCipher::none(),
    )
    .expect("our stanza-create");

    let our_conf = write_conf(&root, "our.conf", &our_repo, &pg_path);
    crate_config::load::cfg_load(&[
        "pgbackrust".to_string(),
        format!("--config={}", our_conf.display()),
        format!("--stanza={STANZA}"),
        "--allow-root".to_string(),
        "backup".to_string(),
        "--type=full".to_string(),
        "--no-archive-check".to_string(),
        "--checksum-page=y".to_string(),
    ]);
    cmd_backup().expect("our backup must succeed");

    let our_label = latest_label(&our_repo);
    let our_manifest = std::fs::read(
        our_repo
            .join("backup")
            .join(STANZA)
            .join(&our_label)
            .join("backup.manifest"),
    )
    .expect("our manifest");

    // ── the reference binary's backup ────────────────────────────────────────
    let oracle_repo = root.join("oracle-repo");
    std::fs::create_dir_all(&oracle_repo).expect("oracle repo");
    let oracle_conf = write_conf(&root, "oracle.conf", &oracle_repo, &pg_path);

    for extra in [
        vec!["stanza-create"],
        vec![
            "backup",
            "--type=full",
            "--no-archive-check",
            "--checksum-page=y",
        ],
    ] {
        let mut args = vec![
            "--config".to_string(),
            oracle_conf.to_string_lossy().to_string(),
            format!("--stanza={STANZA}"),
            "--allow-root".to_string(),
        ];
        args.extend(extra.iter().map(|s| s.to_string()));
        let output = Command::new(ORACLE)
            .args(&args)
            .output()
            .expect("run oracle");
        assert!(
            output.status.success(),
            "reference binary {args:?} failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }

    let oracle_label = latest_label(&oracle_repo);
    let oracle_manifest = std::fs::read(
        oracle_repo
            .join("backup")
            .join(STANZA)
            .join(&oracle_label)
            .join("backup.manifest"),
    )
    .expect("oracle manifest");

    // ── compare the page checksum fields, file for file ──────────────────────
    // The comparison is over the files both binaries recorded: the manifests legitimately differ in
    // `backup_label`/tablespace handling and repository layout, but every file present in both must
    // carry the same page checksum fields.
    let ours = checksum_fields(&our_manifest);
    let theirs = checksum_fields(&oracle_manifest);
    let mut compared = 0usize;
    let mut diffs: Vec<String> = Vec::new();
    for (name, ours_value) in &ours {
        let Some(theirs_value) = theirs.get(name) else {
            continue;
        };
        compared += 1;
        if ours_value != theirs_value {
            diffs.push(format!(
                "{name}: ours={ours_value:?} oracle={theirs_value:?}"
            ));
        }
    }
    assert!(
        diffs.is_empty(),
        "page checksum fields differ from the reference binary:\n{}",
        diffs.join("\n")
    );
    assert!(compared > 0, "no files were compared");

    // Upstream resets `--checksum-page=y` with a warning when the cluster has page checksums
    // disabled (`backup.c:163-168`), and this fixture cluster does. On a cluster with checksums
    // enabled the same comparison becomes decisive: the corrupt page is reported on page 0 by
    // both binaries.
    let (checksum_page, error_list) = ours
        .get(CORRUPT_PG)
        .map(|(cp, el)| (*cp, el.clone()))
        .unwrap_or_else(|| panic!("{CORRUPT_PG} missing from the comparison"));
    if control.data_checksum_version != 0 {
        assert!(checksum_page, "the corrupt relation must be page-checked");
        assert_eq!(
            error_list.as_deref(),
            Some("[0]"),
            "the corrupt page must be recorded as page 0"
        );
    } else {
        assert!(
            !checksum_page,
            "checksum-page must reset to false on a cluster without page checksums"
        );
        eprintln!(
            "note: fixture cluster has page checksums disabled, so the oracle comparison covers \
             the option resolution; the error structure is pinned by the copy-path tests"
        );
    }

    let _ = std::fs::remove_dir_all(&root);
}
