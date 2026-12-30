//! The data-file key of an encrypted backup set.
//!
//! A backup set has one key: a full backup creates it (`backup.c:244`), a differential or
//! incremental takes it from the prior manifest (`incr.c.inc:150`), and a resumed backup takes it
//! from the manifest it resumes. Files of earlier backups are read with the key of the backup being
//! restored, so a second key in the set makes it unrestorable, while `verify` accepts it.
//!
//! The backups are offline, from a minimal PGDATA built around the committed `pg_control`, so no
//! server is needed. They share the process-global configuration, hence the single `#[test]`.

use std::path::{Path, PathBuf};

use crate_command::backup::cmd_backup;
use crate_command::restore::restore_from_repo;
use crate_command::stanza::{RepoCipher, pg_control_from_path, stanza_create_repo};
use crate_crypto::spec::CIPHER_TYPE_AES_256_CBC;
use crate_info::info_backup::{info_backup_cipher_spec_manifest, info_backup_load_file};
use crate_info::manifest::manifest_load_file_cipher;

const STANZA: &str = "test";

/// 32 decoded bytes of a generated passphrase (the format-6 policy requires one).
const CIPHER_PASS: &str = "SOb5SRNoVLdVRtr2K3lr/oDmocARh2c+SObK6H8CtFY=";

/// Files changed before every backup, and one that stays in the first full backup.
const CHANGED: &str = "base/1/100";
const KEPT: &str = "base/1/200";

struct Case {
    root: PathBuf,
    pg: PathBuf,
    backup: PathBuf,
    conf: PathBuf,
    options: &'static [&'static str],
}

impl Case {
    fn new(name: &str, format: u32, options: &'static [&'static str]) -> Self {
        let root =
            std::env::temp_dir().join(format!("pgbr-cipher-chain-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (pg, repo, log) = (root.join("pg"), root.join("repo"), root.join("log"));
        for dir in [&pg.join("global"), &pg.join("base/1"), &repo, &log] {
            std::fs::create_dir_all(dir).expect("create test dir");
        }
        std::fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../crate-postgres/tests/fixtures/pg16.pg_control"),
            pg.join("global/pg_control"),
        )
        .expect("copy pg_control");
        std::fs::write(pg.join("PG_VERSION"), "16\n").expect("PG_VERSION");
        std::fs::write(pg.join(KEPT), vec![b'k'; 300_000]).expect("kept file");
        std::fs::write(pg.join(CHANGED), vec![b'a'; 300_000]).expect("changed file");

        stanza_create_repo(
            STANZA,
            &pg_control_from_path(pg.to_str().unwrap()).expect("read pg_control"),
            "repo1",
            repo.to_str().unwrap(),
            format,
            0,
            &RepoCipher {
                cipher_type: CIPHER_TYPE_AES_256_CBC,
                pass: CIPHER_PASS.to_string(),
            },
        )
        .expect("stanza-create");

        let conf = root.join("pgbackrest.conf");
        std::fs::write(
            &conf,
            format!(
                "[global]\nrepo1-path={}\nrepo1-cipher-type=aes-256-cbc\n\
                 repo1-cipher-pass={CIPHER_PASS}\nlog-path={}\nlog-level-console=off\n\n\
                 [{STANZA}]\npg1-path={}\n",
                repo.display(),
                log.display(),
                pg.display(),
            ),
        )
        .expect("write config");

        Self {
            backup: repo.join("backup").join(STANZA),
            root,
            pg,
            conf,
            options,
        }
    }

    /// Change one block of a file, then back up. Labels are per second, so wait for the next one.
    fn backup(&self, backup_type: &str, seed: u8) -> String {
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let path = self.pg.join(CHANGED);
        let mut content = std::fs::read(&path).expect("read changed file");
        content[usize::from(seed) * 8192] = seed;
        std::fs::write(&path, content).expect("change file");
        self.run(backup_type)
    }

    fn run(&self, backup_type: &str) -> String {
        let mut args = vec![
            "pgbackrust".to_string(),
            format!("--config={}", self.conf.display()),
            format!("--stanza={STANZA}"),
            "--allow-root".to_string(),
            "backup".to_string(),
            "--no-online".to_string(),
            format!("--type={backup_type}"),
        ];
        args.extend(self.options.iter().map(|value| (*value).to_string()));
        crate_config::load::cfg_load(&args);
        cmd_backup().unwrap_or_else(|error| panic!("{backup_type} backup: {}", error.message()));

        std::fs::read_link(self.backup.join("latest"))
            .expect("latest symlink")
            .to_string_lossy()
            .to_string()
    }

    /// Restore a backup, compare it with the current data, and return the key of its files.
    fn restore(&self, label: &str) -> Vec<u8> {
        let info = info_backup_load_file(
            self.backup.join("backup.info").to_str().unwrap(),
            Some(CIPHER_PASS.as_bytes()),
        )
        .expect("load backup.info");
        let manifest_key = info_backup_cipher_spec_manifest(&info, label).expect("manifest key");

        let target = self.root.join(format!("restore-{label}"));
        std::fs::create_dir(&target).expect("restore dir");
        restore_from_repo(
            self.root.join("repo").to_str().unwrap(),
            STANZA,
            label,
            target.to_str().unwrap(),
            &manifest_key,
        )
        .unwrap_or_else(|error| panic!("restore {label}: {}", error.message()));
        for name in [KEPT, CHANGED] {
            assert!(
                std::fs::read(target.join(name)).expect("restored file")
                    == std::fs::read(self.pg.join(name)).expect("source file"),
                "{label}: {name} differs after the restore"
            );
        }

        manifest_load_file_cipher(
            self.backup
                .join(label)
                .join("backup.manifest")
                .to_str()
                .unwrap(),
            &manifest_key,
        )
        .expect("load manifest")
        .cipher_spec()
        .expect("file key")
        .pass()
        .to_vec()
    }
}

#[test]
fn a_backup_set_keeps_the_key_of_its_full_backup() {
    for (name, format, options) in [
        ("format5", 5, &[][..]),
        ("format6", 6, &[][..]),
        (
            "bundle-block",
            5,
            &["--repo1-bundle", "--repo1-block", "--compress-type=zst"][..],
        ),
    ] {
        let case = Case::new(name, format, options);

        let key = case.restore(&case.backup("full", 1));
        assert!(!key.is_empty(), "{name}: the full backup must have a key");
        for (backup_type, seed) in [("incr", 2), ("diff", 3), ("incr", 4)] {
            let label = case.backup(backup_type, seed);
            assert!(
                case.restore(&label) == key,
                "{name}: the {backup_type} backup changed the key of its set"
            );
        }

        // A new set gets a key of its own
        let info = case.backup.join("backup.info");
        let info_before = std::fs::read(&info).expect("read backup.info");
        let full = case.backup("full", 5);
        let full_key = case.restore(&full);
        assert!(full_key != key, "{name}: two sets share a key");

        // Leave what an interrupted run leaves, then run again. At format 6 backup.info already
        // holds the manifest key of the interrupted set, so it is not rewound.
        if format < 6 {
            for file in ["backup.info", "backup.info.copy"] {
                std::fs::write(case.backup.join(file), &info_before).expect("rewind backup.info");
            }
            std::fs::remove_file(case.backup.join(&full).join("backup.manifest"))
                .expect("remove manifest");
            std::fs::remove_dir_all(case.root.join(format!("restore-{full}")))
                .expect("remove the first restore");

            assert_eq!(case.run("full"), full, "{name}: the backup must be resumed");
            assert!(
                case.restore(&full) == full_key,
                "{name}: the resumed backup changed the key of its files"
            );
        }

        std::fs::remove_dir_all(&case.root).expect("remove test dir");
    }
}
