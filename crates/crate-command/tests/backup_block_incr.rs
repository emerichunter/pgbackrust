//! `--repo-block` (block-incremental) write path, exercised deterministically.
//!
//! `--repo-block` requires `--repo-bundle` (the config `depend` on the option), so a
//! block-incremental backup is also the `bundleRaw` write path: a file whose original size is within
//! `repo-bundle-limit` is stored inside a bundle through the block-incremental filter, and a larger
//! file is stored on its own `.pgbi` path. Both are exercised here.
//!
//! The **second generation** is the decisive check. Files are synthetic data in the PostgreSQL data
//! directory, so the test controls exactly which bytes change: after a full backup, one block of the
//! large file is overwritten and a diff backup is taken. The diff must store only that block — its
//! stored size must be far below the full's, and its block map must reference the prior backup for
//! every other block. The map is read with the same reader the restore path uses, so "it worked" is
//! not the claim; the bytes are.
//!
//! Synthetic files are used rather than a real relation because a page's first read sets its
//! visibility hint bits, which changes the page bytes; that would make every block look changed and
//! hide the block reuse the test is about.
//!
//! The oracle differential (each binary restores the other's block-incremental backup) lives in
//! `backup_block_incr_oracle.rs` and is opt-in.

use std::path::{Path, PathBuf};

use crate_command::backup::cmd_backup;
use crate_command::block_map::{BlockMap, block_map_new_read};
use crate_command::stanza::{RepoCipher, pg_control_from_path, stanza_create_repo};
use crate_info::manifest::{Manifest, manifest_load};
use crate_io::Read;
use crate_io::buffer_read::BufferRead;
use crate_types::Buffer;

const STANZA: &str = "test";
const REPO_FORMAT: u32 = 5;

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-block-incr-{name}-{}-{}",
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

/// The cluster the backup copies: `PGBR_PGDATA` when set, else the host default.
fn pgdata() -> String {
    std::env::var("PGBR_PGDATA").unwrap_or_else(|_| "/var/lib/postgresql/16/main".to_string())
}

/// The port the cluster listens on, from `postmaster.pid` (line 4). `None` when the file is absent.
fn pgdata_port(dir: &str) -> Option<u16> {
    let pid = std::fs::read_to_string(format!("{dir}/postmaster.pid")).ok()?;
    pid.lines().nth(3)?.trim().parse().ok()
}

fn make_repo(root: &Path, repo: &Path, log: &Path, live: &str, port: u16) -> PathBuf {
    std::fs::create_dir(repo).expect("create repo root");
    std::fs::create_dir(log).expect("create log root");

    let control = pg_control_from_path(live).expect("read pg_control");
    stanza_create_repo(
        STANZA,
        &control,
        "repo1",
        repo.to_str().unwrap(),
        REPO_FORMAT,
        0,
        &RepoCipher::none(),
    )
    .expect("stanza-create");

    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlog-level-console=off\n\n[test]\npg1-path={live}\npg1-port={port}\n",
            repo.display(),
            log.display(),
        ),
    )
    .expect("write config");
    conf
}

/// Run a block-incremental offline backup: `--repo-bundle` is required for `--repo-block` to
/// resolve, and `--no-online` keeps the test independent of a running server.
fn run_backup(conf: &Path, backup_type: &str) -> crate_error::Result<()> {
    let args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        "--stanza=test".to_string(),
        "--allow-root".to_string(),
        "backup".to_string(),
        format!("--type={backup_type}"),
        "--no-online".to_string(),
        "--force".to_string(),
        "--no-archive-check".to_string(),
        "--repo1-bundle=y".to_string(),
        "--repo1-block=y".to_string(),
    ];
    crate_config::load::cfg_load(&args);
    cmd_backup()
}

fn latest_label(repo: &Path) -> String {
    std::fs::read_link(repo.join(format!("backup/{STANZA}/latest")))
        .expect("latest symlink")
        .to_string_lossy()
        .to_string()
}

fn load_manifest(repo: &Path, label: &str) -> Manifest {
    let path = repo.join(format!("backup/{STANZA}/{label}/backup.manifest"));
    let bytes = std::fs::read(&path).expect("read backup.manifest");
    manifest_load(&bytes).expect("our manifest reader must parse the manifest")
}

/// Name of a synthetic relation file in the manifest: a numeric file inside a database directory.
fn synthetic_name(db_oid: &str, rel: &str) -> String {
    format!("pg_data/base/{db_oid}/{rel}")
}

/// Write `len` bytes of deterministic, incompressible data so a stored super block is about the
/// same size as the raw bytes and a size comparison is meaningful.
fn write_synthetic(path: &Path, len: usize, seed: u64) {
    let mut data = vec![0u8; len];
    let mut x = seed | 1;
    for byte in data.iter_mut() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *byte = (x >> 24) as u8;
    }
    std::fs::write(path, &data).expect("write synthetic file");
}

/// Read a block map of `size` bytes at `offset` from a repository file and parse it with the same
/// reader the restore path uses.
fn read_block_map(
    path: &Path,
    offset: u64,
    size: u64,
    block_size: usize,
    checksum_size: usize,
) -> BlockMap {
    use std::io::{Read as _, Seek as _, SeekFrom};

    let mut file = std::fs::File::open(path).expect("open stored file");
    file.seek(SeekFrom::Start(offset)).expect("seek map");
    let mut bytes = vec![0u8; size as usize];
    file.read_exact(&mut bytes).expect("read map");

    let buffer = Buffer::from_bytes(&bytes);
    let mut read = Read::new_open(BufferRead::new(&buffer)).expect("map buffer read");
    block_map_new_read(&mut read, block_size, checksum_size).expect("parse block map")
}

fn stored_path(repo: &Path, label: &str, file: &crate_info::manifest::ManifestFile) -> PathBuf {
    if file.bundle_id != 0 {
        repo.join(format!("backup/{STANZA}/{label}/bundle/{}", file.bundle_id))
    } else {
        repo.join(format!(
            "backup/{STANZA}/{label}/{}.pgbi",
            file.name.log_text()
        ))
    }
}

#[test]
fn block_incremental_second_generation_stores_only_changed_blocks() {
    let live = pgdata();
    if !Path::new(&live).join("global/pg_control").exists() {
        eprintln!("skipping: {live} is not a PostgreSQL data directory");
        return;
    }
    let port = pgdata_port(&live).unwrap_or(5432);

    let root = temp_root("gen2");
    let repo = root.join("repo");
    let log = root.join("log");
    let conf = make_repo(&root, &repo, &log, &live, port);

    // Two synthetic files: one above `repo-bundle-limit` (2MiB) stored on its own `.pgbi` path, and
    // one small enough to be stored inside a bundle (`bundleRaw`). Both are numeric names in a
    // database directory, so the manifest walk includes them and the cluster ignores them.
    const LARGE_LEN: usize = 4 * 1024 * 1024;
    const SMALL_LEN: usize = 64 * 1024;
    let large = PathBuf::from(&live).join("base/1/2000001");
    let small = PathBuf::from(&live).join("base/1/2000002");
    write_synthetic(&large, LARGE_LEN, 0x1234_5678);
    write_synthetic(&small, SMALL_LEN, 0x9abc_def0);

    // ── full backup ─────────────────────────────────────────────────────
    run_backup(&conf, "full").expect("block-incremental full backup must succeed");
    let full_label = latest_label(&repo);
    let full_manifest = load_manifest(&repo, &full_label);

    assert!(
        full_manifest.data.block_incr,
        "the full manifest must record the block-incremental option"
    );
    assert!(
        full_manifest.data.bundle_raw,
        "a block-incremental backup stores bundles raw (bundleRaw)"
    );

    let find = |manifest: &Manifest, name: &str| -> crate_info::manifest::ManifestFile {
        for idx in 0..manifest.file_total() {
            let file = manifest.file(idx as u32).clone();
            if file.name.log_text() == name {
                return file;
            }
        }
        panic!("{name} not found in the manifest");
    };

    let large_name = synthetic_name("1", "2000001");
    let small_name = synthetic_name("1", "2000002");

    let full_large = find(&full_manifest, &large_name);
    assert!(
        full_large.block_incr_size > 0 && full_large.block_incr_map_size > 0,
        "the large file must be block-incremental with a map"
    );
    assert_eq!(
        full_large.bundle_id, 0,
        "a file above repo-bundle-limit is stored standalone"
    );

    let full_large_stored = stored_path(&repo, &full_label, &full_large);
    let full_large_size = std::fs::metadata(&full_large_stored)
        .expect("large .pgbi exists")
        .len();
    assert_eq!(
        full_large_size, full_large.size_repo,
        "the stored file size must match the manifest's repo size"
    );

    // The full's map references the full itself for every block.
    let full_map = read_block_map(
        &full_large_stored,
        full_large.size_repo - full_large.block_incr_map_size,
        full_large.block_incr_map_size,
        full_large.block_incr_size as usize,
        full_large.block_incr_checksum_size as usize,
    );
    let full_reference = full_manifest.reference_list.size() - 1;
    assert!(full_map.size() > 0);
    for item in full_map.items() {
        assert_eq!(item.reference, full_reference);
    }

    // ── a small block-incremental file is stored inside a bundle ────────
    let full_small = find(&full_manifest, &small_name);
    assert!(
        full_small.block_incr_size > 0 && full_small.block_incr_map_size > 0,
        "the small file must be block-incremental with a map"
    );
    assert_ne!(
        full_small.bundle_id, 0,
        "a file within repo-bundle-limit is stored in a bundle (bundleRaw)"
    );

    let bundle = stored_path(&repo, &full_label, &full_small);
    let bundle_len = std::fs::metadata(&bundle).expect("bundle exists").len();
    let small_map_offset =
        full_small.bundle_offset + full_small.size_repo - full_small.block_incr_map_size;
    assert!(
        small_map_offset + full_small.block_incr_map_size <= bundle_len,
        "the small file's map must be inside its bundle"
    );
    let small_map = read_block_map(
        &bundle,
        small_map_offset,
        full_small.block_incr_map_size,
        full_small.block_incr_size as usize,
        full_small.block_incr_checksum_size as usize,
    );
    assert!(small_map.size() > 0);
    for item in small_map.items() {
        assert_eq!(
            item.bundle_id, full_small.bundle_id,
            "a bundled file's map must name its own bundle"
        );
        assert!(
            item.offset >= full_small.bundle_offset,
            "a super block must not precede its file in the bundle"
        );
    }

    // ── change one block of the large file, then diff ───────────────────
    let block_size = full_large.block_incr_size as usize;
    let middle = (LARGE_LEN / 2 / block_size) * block_size;
    {
        let mut data = std::fs::read(&large).expect("read large file");
        for byte in &mut data[middle..middle + block_size] {
            *byte ^= 0xff;
        }
        std::fs::write(&large, &data).expect("rewrite large file");
    }

    run_backup(&conf, "diff").expect("block-incremental diff backup must succeed");
    let diff_label = latest_label(&repo);
    let diff_manifest = load_manifest(&repo, &diff_label);

    let diff_large = find(&diff_manifest, &large_name);
    assert_eq!(
        diff_large.block_incr_size, full_large.block_incr_size,
        "the block size must not change inside a backup set"
    );
    assert!(
        diff_large.block_incr_map_size > 0,
        "the diff must store a block map"
    );
    assert!(
        diff_large.reference.is_none(),
        "a changed file must not keep a reference to the prior backup"
    );

    let diff_large_stored = stored_path(&repo, &diff_label, &diff_large);
    let diff_large_size = std::fs::metadata(&diff_large_stored)
        .expect("diff .pgbi exists")
        .len();
    assert_eq!(diff_large_size, diff_large.size_repo);

    // Only one block changed, so the stored super block list must be a small fraction of the full's.
    assert!(
        diff_large_size * 4 < full_large_size,
        "the diff stored {diff_large_size} bytes for a {LARGE_LEN}-byte file; the full stored {full_large_size}"
    );

    // The diff's map references the full for every block but the changed one, which is stored in the
    // diff. Read it back and check both references are present.
    let diff_map = read_block_map(
        &diff_large_stored,
        diff_large.size_repo - diff_large.block_incr_map_size,
        diff_large.block_incr_map_size,
        diff_large.block_incr_size as usize,
        diff_large.block_incr_checksum_size as usize,
    );
    let diff_reference = diff_manifest.reference_list.size() - 1;
    assert_ne!(full_reference, diff_reference);

    let mut from_full = 0usize;
    let mut from_diff = 0usize;
    for item in diff_map.items() {
        if item.reference == full_reference {
            from_full += 1;
        } else if item.reference == diff_reference {
            from_diff += 1;
        } else {
            panic!("unexpected reference {} in the diff map", item.reference);
        }
    }
    assert!(
        from_full + 1 >= diff_map.size(),
        "all but the changed block must reference the full backup, got {from_full} from full"
    );
    assert!(
        (1..=2).contains(&from_diff),
        "exactly the changed block must be stored in the diff, got {from_diff}"
    );

    // The diff's stored super block sits at offset 0 of its own file.
    assert!(
        diff_map
            .items()
            .iter()
            .filter(|item| item.reference == diff_reference)
            .all(|item| item.bundle_id == 0 && item.offset == 0)
    );

    let _ = std::fs::remove_file(&large);
    let _ = std::fs::remove_file(&small);
    let _ = std::fs::remove_dir_all(&root);
}
