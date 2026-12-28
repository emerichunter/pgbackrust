//! Oracle differential for the compression codecs (`src/common/compress`, the write side).
//!
//! PgBackRust must write a repository with **any** `--compress-type` the reference binary can read,
//! and read any the reference binary writes — the codec is the user's choice for a whole
//! repository, so getting three of four (or only the gzip half) is a real gap.
//!
//! The check decides the round because a codec that merely round-trips through our own reader
//! proves nothing: a writer that stored the raw bytes, or a frame the reference decoder rejects,
//! would still pass. So this test writes with each of `none`, `gz`, `bz2`, `lz4` and `zst`, and
//! for each:
//!
//! 1. the **reference binary restores our backup** and the synthetic relation comes back byte for
//!    byte, and
//! 2. **we restore the reference binary's backup** and the same bytes come back,
//!
//! plus one whole-tree comparison per direction for `lz4` (two readers of the *same* backup). The
//! repository layout is checked as well: a codec stores its extension under `pg_data/`, `none`
//! stores the file bare.
//!
//! The source is a minimal offline data directory built from the seed cluster's `pg_control` and
//! `PG_VERSION` plus the synthetic relation, so the test is fast and deterministic (a live
//! cluster's files churn between backups, which would make whole-tree comparisons flaky).
//!
//! The same run pins the log surface: a `--type=diff` that requests a codec other than its
//! prior's is reset, with upstream's warning (`incr.c.inc:61-72`).
//!
//! Everything lives in one `#[test]` because both halves mutate the process-wide config through
//! `cfgLoad`, and two tests in one binary share that state.
//!
//! Opt in with `PGBR_VERIFY_ORACLE=1`; skipped when the reference binary or the seed cluster is
//! absent.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate_command::backup::cmd_backup;
use crate_command::restore::restore_from_repo;
use crate_command::stanza::{RepoCipher, pg_control_from_path, stanza_create_repo};
use crate_crypto::spec::CipherSpec;
use crate_info::manifest::{Manifest, manifest_load_file_cipher};

const ORACLE: &str = "/root/.hermes/tools/pgbackrest-oracle-8a411902";
const STANZA: &str = "test";
const REPO_FORMAT: u32 = 5;

/// The codecs the reference binary and this port both support.
const CODECS: [&str; 5] = ["none", "gz", "bz2", "lz4", "zst"];

/// The synthetic relation inside the data directory.
const SYNTHETIC: &str = "base/1/2100001";
/// Its length: large enough that a codec must actually compress, small enough to stay fast.
const SYNTHETIC_LEN: usize = 128 * 1024;

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-codec-oracle-{name}-{}-{}",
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

fn write_conf(root: &Path, who: &str, repo: &Path, pg: &Path) -> PathBuf {
    let log = root.join(who).join("log");
    std::fs::create_dir_all(&log).expect("create log dir");
    let conf = root.join(format!("{who}.conf"));
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlog-level-console=off\n\
             log-level-file=detail\nprocess-max=1\n\n[{STANZA}]\npg1-path={}\n",
            repo.display(),
            log.display(),
            pg.display(),
        ),
    )
    .expect("write config");
    conf
}

fn oracle(conf: &Path, args: &[&str]) {
    let output = Command::new(ORACLE)
        .arg(format!("--config={}", conf.display()))
        .arg(format!("--stanza={STANZA}"))
        .arg("--allow-root")
        .args(args)
        .output()
        .expect("run the reference binary");
    assert!(
        output.status.success(),
        "reference binary {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Our equivalent of the oracle command: an offline full (or diff) backup with a chosen codec.
fn our_backup(conf: &Path, backup_type: &str, compress_type: &str) {
    our_backup_extra(conf, backup_type, compress_type, &[]);
}

fn our_backup_extra(conf: &Path, backup_type: &str, compress_type: &str, extra: &[&str]) {
    label_tick();
    let mut args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        format!("--stanza={STANZA}"),
        "--allow-root".to_string(),
        "backup".to_string(),
        format!("--type={backup_type}"),
        "--no-online".to_string(),
        format!("--compress-type={compress_type}"),
    ];
    args.extend(extra.iter().map(|value| (*value).to_string()));
    crate_config::load::cfg_load(&args);
    cmd_backup().expect("our backup must succeed");
}

fn oracle_backup(conf: &Path, backup_type: &str, compress_type: &str) {
    oracle_backup_extra(conf, backup_type, compress_type, &[]);
}

fn oracle_backup_extra(conf: &Path, backup_type: &str, compress_type: &str, extra: &[&str]) {
    label_tick();
    let mut args = vec![
        "backup".to_string(),
        format!("--type={backup_type}"),
        "--no-online".to_string(),
        format!("--compress-type={compress_type}"),
    ];
    args.extend(extra.iter().map(|value| (*value).to_string()));
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    oracle(conf, &refs);
}

/// A backup label has one-second resolution and must be strictly later than the previous one, so
/// two tiny backups in the same second collide (`ClockError`). The whole test runs in well under a
/// minute but every backup here is sub-second, so wait for the next label tick.
fn label_tick() {
    std::thread::sleep(std::time::Duration::from_millis(1100));
}

fn latest_label(repo: &Path) -> String {
    std::fs::read_link(repo.join(format!("backup/{STANZA}/latest")))
        .expect("latest symlink")
        .to_string_lossy()
        .to_string()
}

fn oracle_restore(repo: &Path, dir: &Path, label: &str) {
    std::fs::create_dir_all(dir).expect("create restore dir");
    let output = Command::new(ORACLE)
        .arg("--stanza")
        .arg(STANZA)
        .arg("--repo1-path")
        .arg(repo)
        .arg("--pg1-path")
        .arg(dir)
        .arg("--log-level-console=off")
        .arg("--type=none")
        .arg("--set")
        .arg(label)
        .arg("--allow-root")
        .arg("restore")
        .output()
        .expect("run oracle restore");
    assert!(
        output.status.success(),
        "the reference binary could not restore {label}:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn our_restore(repo: &Path, dir: &Path, label: &str) {
    std::fs::create_dir_all(dir).expect("create restore dir");
    restore_from_repo(
        repo.to_str().unwrap(),
        STANZA,
        label,
        dir.to_str().unwrap(),
        &CipherSpec::none(),
    )
    .expect("our restore must succeed");
}

fn assert_trees_equal(left: &Path, right: &Path) {
    let output = Command::new("diff")
        .arg("-r")
        .arg("--no-dereference")
        .args(["-x", "postgresql.auto.conf"])
        .args(["-x", "recovery.signal"])
        .args(["-x", "standby.signal"])
        .args(["-x", "recovery.conf"])
        .arg(left)
        .arg(right)
        .output()
        .expect("run diff");
    assert!(
        output.status.success(),
        "the restored trees differ:\n{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

/// The repository path of a manifest file, with a codec's extension appended (`none` adds none).
fn repo_file(repo: &Path, label: &str, source: &str, codec: &str) -> PathBuf {
    let ext = if codec == "none" {
        String::new()
    } else {
        format!(".{codec}")
    };
    repo.join(format!("backup/{STANZA}/{label}/pg_data/{source}{ext}"))
}

/// Build a minimal offline data directory: the seed cluster's control file and `PG_VERSION` plus a
/// deterministic, compressible relation.
fn minimal_pg(root: &Path, seed: &str) -> PathBuf {
    let pg = root.join("pg");
    std::fs::create_dir_all(pg.join("global")).expect("create pg global");
    std::fs::create_dir_all(pg.join("base/1")).expect("create pg base");
    std::fs::copy(
        PathBuf::from(seed).join("PG_VERSION"),
        pg.join("PG_VERSION"),
    )
    .expect("copy PG_VERSION");
    std::fs::copy(
        PathBuf::from(seed).join("global/pg_control"),
        pg.join("global/pg_control"),
    )
    .expect("copy pg_control");
    write_synthetic(&pg.join(SYNTHETIC), SYNTHETIC_LEN, 0x5eed_1234);
    pg
}

/// Write a deterministic, compressible relation.
fn write_synthetic(path: &Path, len: usize, seed: u64) {
    let mut data = vec![0u8; len];
    let mut x = seed | 1;
    for byte in data.iter_mut() {
        // Mostly a repeating byte so a codec must actually compress, with a little noise.
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *byte = if (x >> 24) < 240 {
            0x41
        } else {
            (x >> 24) as u8
        };
    }
    std::fs::write(path, &data).expect("write synthetic file");
}

/// Change the synthetic relation so a diff has something to copy.
fn touch_synthetic(pg: &Path) {
    let path = pg.join(SYNTHETIC);
    let mut data = std::fs::read(&path).expect("read synthetic file");
    data.resize(data.len() + 1, 0x42);
    std::fs::write(&path, &data).expect("extend synthetic file");
}

/// Load the manifest a repository stores, through our own reader.
fn load_manifest(repo: &Path, label: &str) -> Manifest {
    let path = repo.join(format!("backup/{STANZA}/{label}/backup.manifest"));
    manifest_load_file_cipher(path.to_str().unwrap(), &CipherSpec::none())
        .expect("load the repository manifest")
}

/// Whether a string has the shape of a backup label (`YYYYMMDD-HHMMSS` + `F`/`D`/`I`).
fn looks_like_label(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 16
        && bytes[8] == b'-'
        && bytes[..8].iter().all(u8::is_ascii_digit)
        && bytes[9..15].iter().all(u8::is_ascii_digit)
        && matches!(bytes[15], b'F' | b'D' | b'I')
}

/// The `compress-type` reset warning from a backup log, with the prior label normalised.
fn compress_warning(log: &str) -> Option<String> {
    for line in log.lines() {
        if !line.contains("backup cannot alter compress-type option") {
            continue;
        }
        let start = line.rfind("WARN: ").map_or(0, |pos| pos + "WARN: ".len());
        let mut message = line[start..].to_string();
        if let Some(label) = message.rsplit(' ').next() {
            if looks_like_label(label) {
                message = message.replace(label, "<LABEL>");
            }
        }
        return Some(message);
    }
    None
}

fn manifest_compress_type(codec: &str) -> crate_info::manifest::CompressType {
    match codec {
        "none" => crate_info::manifest::CompressType::None,
        "gz" => crate_info::manifest::CompressType::Gz,
        "bz2" => crate_info::manifest::CompressType::Bz2,
        "lz4" => crate_info::manifest::CompressType::Lz4,
        "zst" => crate_info::manifest::CompressType::Zst,
        other => panic!("unknown codec {other}"),
    }
}

#[test]
fn codec_differential_against_the_oracle() {
    if std::env::var("PGBR_VERIFY_ORACLE").is_err() {
        eprintln!("skipping: set PGBR_VERIFY_ORACLE=1 to run the codec oracle differential");
        return;
    }
    assert!(
        Path::new(ORACLE).exists(),
        "PGBR_VERIFY_ORACLE is set but the reference binary is missing at {ORACLE}"
    );
    let seed = pgdata();
    assert!(
        !seed.is_empty() && Path::new(&seed).join("global/pg_control").exists(),
        "PGBR_VERIFY_ORACLE is set but PGBR_PGDATA does not point at a PostgreSQL data directory"
    );

    let root = temp_root("codecs");
    let pg = minimal_pg(&root, &seed);
    let control = pg_control_from_path(pg.to_str().unwrap()).expect("read pg_control");
    let source_bytes = std::fs::read(pg.join(SYNTHETIC)).expect("synthetic source");

    // ── our repository: one offline full backup per codec ─────────────────
    let our_repo = root.join("our-repo");
    std::fs::create_dir_all(&our_repo).expect("our repo dir");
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
    let our_conf = write_conf(&root, "ours", &our_repo, &pg);

    let mut our_labels = Vec::new();
    for codec in CODECS {
        our_backup(&our_conf, "full", codec);
        let label = latest_label(&our_repo);

        // Repository layout: the codec decides the stored name.
        let stored = repo_file(&our_repo, &label, SYNTHETIC, codec);
        assert!(
            stored.exists(),
            "codec {codec} must store {SYNTHETIC} at {}",
            stored.display()
        );
        assert_eq!(
            load_manifest(&our_repo, &label)
                .data
                .backup_option_compress_type,
            manifest_compress_type(codec),
            "codec {codec} must be recorded in the manifest"
        );

        // The reference binary decompresses our codec back to the original bytes.
        let dir = root.join(format!("oracle-of-our-{codec}"));
        oracle_restore(&our_repo, &dir, &label);
        assert_eq!(
            std::fs::read(dir.join(SYNTHETIC)).expect("oracle-restored synthetic"),
            source_bytes,
            "the reference binary must decompress our {codec} backup to the source bytes"
        );

        our_labels.push((codec, label));
    }

    // Our own reader of our own non-gz backup, compared whole-tree to the reference reader of the
    // same backup.
    let our_lz4_label = labels_for(&our_labels, "lz4");
    let our_dir = root.join("ours-of-our-lz4");
    our_restore(&our_repo, &our_dir, our_lz4_label);
    assert_trees_equal(&root.join("oracle-of-our-lz4"), &our_dir);

    // ── the reference repository: one offline full backup per codec ───────
    let oracle_repo = root.join("oracle-repo");
    std::fs::create_dir_all(&oracle_repo).expect("oracle repo dir");
    stanza_create_repo(
        STANZA,
        &control,
        "repo1",
        oracle_repo.to_str().unwrap(),
        REPO_FORMAT,
        0,
        &RepoCipher::none(),
    )
    .expect("oracle stanza-create");
    let oracle_conf = write_conf(&root, "oracle", &oracle_repo, &pg);

    let mut oracle_labels = Vec::new();
    for codec in CODECS {
        oracle_backup(&oracle_conf, "full", codec);
        let label = latest_label(&oracle_repo);

        // The reference binary stores the codec's extension; we must read it back.
        let stored = repo_file(&oracle_repo, &label, SYNTHETIC, codec);
        assert!(
            stored.exists(),
            "the reference binary must store {SYNTHETIC} at {}",
            stored.display()
        );

        let dir = root.join(format!("ours-of-oracle-{codec}"));
        our_restore(&oracle_repo, &dir, &label);
        assert_eq!(
            std::fs::read(dir.join(SYNTHETIC)).expect("our-restored synthetic"),
            source_bytes,
            "we must decompress the reference binary's {codec} backup to the source bytes"
        );

        oracle_labels.push((codec, label));
    }

    // The reference binary's reader of its own lz4 backup, compared whole-tree to ours (same
    // backup, so the comparison is deterministic).
    let oracle_lz4_label = labels_for(&oracle_labels, "lz4");
    let oracle_dir = root.join("oracle-of-oracle-lz4");
    oracle_restore(&oracle_repo, &oracle_dir, oracle_lz4_label);
    assert_trees_equal(&oracle_dir, &root.join("ours-of-oracle-lz4"));

    // ── block-incremental inside bundles with a non-gzip codec ────────────
    // `--repo-block` requires `--repo-bundle`. A relation above the bundle limit is stored
    // standalone as a `.pgbi` file; the smaller one lives inside a bundle, raw. Both lz4.
    let big = "base/1/2100002";
    write_synthetic(&pg.join(big), 3 * 1024 * 1024, 0xabc_def);
    let block_flags = ["--repo1-block=y", "--repo1-bundle=y"];

    let block_repo = root.join("block-repo");
    std::fs::create_dir_all(&block_repo).expect("block repo dir");
    stanza_create_repo(
        STANZA,
        &control,
        "repo1",
        block_repo.to_str().unwrap(),
        REPO_FORMAT,
        0,
        &RepoCipher::none(),
    )
    .expect("block stanza-create");
    let block_conf = write_conf(&root, "block-ours", &block_repo, &pg);
    our_backup_extra(&block_conf, "full", "lz4", &block_flags);
    let block_label = latest_label(&block_repo);
    let block_dir = root.join("oracle-of-our-block");
    oracle_restore(&block_repo, &block_dir, &block_label);
    for name in [SYNTHETIC, big] {
        assert_eq!(
            std::fs::read(block_dir.join(name)).expect("oracle-restored block file"),
            std::fs::read(pg.join(name)).expect("source block file"),
            "the reference binary must restore our bundled lz4 {name} byte for byte"
        );
    }

    let block_repo_oracle = root.join("block-repo-oracle");
    std::fs::create_dir_all(&block_repo_oracle).expect("block repo dir");
    stanza_create_repo(
        STANZA,
        &control,
        "repo1",
        block_repo_oracle.to_str().unwrap(),
        REPO_FORMAT,
        0,
        &RepoCipher::none(),
    )
    .expect("block stanza-create");
    let block_conf_oracle = write_conf(&root, "block-oracle", &block_repo_oracle, &pg);
    oracle_backup_extra(&block_conf_oracle, "full", "lz4", &block_flags);
    let block_label_oracle = latest_label(&block_repo_oracle);
    let block_dir_ours = root.join("ours-of-oracle-block");
    our_restore(&block_repo_oracle, &block_dir_ours, &block_label_oracle);
    for name in [SYNTHETIC, big] {
        assert_eq!(
            std::fs::read(block_dir_ours.join(name)).expect("our-restored block file"),
            std::fs::read(pg.join(name)).expect("source block file"),
            "we must restore the reference binary's bundled lz4 {name} byte for byte"
        );
    }

    // ── the compress-type reset warning ───────────────────────────────────
    let warn_repo = root.join("warn-repo");
    std::fs::create_dir_all(&warn_repo).expect("warn repo dir");
    stanza_create_repo(
        STANZA,
        &control,
        "repo1",
        warn_repo.to_str().unwrap(),
        REPO_FORMAT,
        0,
        &RepoCipher::none(),
    )
    .expect("warn stanza-create");
    let warn_conf = write_conf(&root, "warn-oracle", &warn_repo, &pg);
    oracle_backup(&warn_conf, "full", "gz");
    touch_synthetic(&pg);
    oracle_backup(&warn_conf, "diff", "lz4");

    let warn_repo_ours = root.join("warn-repo-ours");
    std::fs::create_dir_all(&warn_repo_ours).expect("warn repo dir");
    stanza_create_repo(
        STANZA,
        &control,
        "repo1",
        warn_repo_ours.to_str().unwrap(),
        REPO_FORMAT,
        0,
        &RepoCipher::none(),
    )
    .expect("warn stanza-create");
    let our_warn_conf = write_conf(&root, "warn-ours", &warn_repo_ours, &pg);
    our_backup(&our_warn_conf, "full", "gz");
    touch_synthetic(&pg);
    our_backup(&our_warn_conf, "diff", "lz4");

    let our_label = latest_label(&warn_repo_ours);
    assert_eq!(
        load_manifest(&warn_repo_ours, &our_label)
            .data
            .backup_option_compress_type,
        manifest_compress_type("gz"),
        "our diff must be reset to the prior codec"
    );

    let our_log = std::fs::read_to_string(
        root.join("warn-ours/log")
            .join(format!("{STANZA}-backup.log")),
    )
    .expect("our backup log");
    let oracle_log = std::fs::read_to_string(
        root.join("warn-oracle/log")
            .join(format!("{STANZA}-backup.log")),
    )
    .expect("oracle backup log");

    let our_warning = compress_warning(&our_log).expect("our reset warning");
    let oracle_warning = compress_warning(&oracle_log).expect("oracle reset warning");
    assert_eq!(
        our_warning, oracle_warning,
        "the compress-type reset warning must match the reference binary"
    );
    assert_eq!(
        our_warning,
        "diff backup cannot alter compress-type option to 'lz4', reset to value in <LABEL>"
    );

    let _ = std::fs::remove_dir_all(&root);
}

/// The label recorded for `codec`.
fn labels_for<'a>(labels: &'a [(&'static str, String)], codec: &str) -> &'a str {
    &labels
        .iter()
        .find(|(name, _)| *name == codec)
        .unwrap_or_else(|| panic!("no label for {codec}"))
        .1
}
