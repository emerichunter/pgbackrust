# Feature Parity Ledger

One-for-one feature parity with pgBackRest. Every row must reach `ported` with all
Definition-of-Done items true (see AGENTS.md section 4). The ledger is the tracking
truth. Machine status lives in .upstream/modules.json. Keep both in sync.

Upstream reference: /root/pgbackrest.

## Commands

| Command | C source | Crate | Status |
|---|---|---|---|
| stanza-create | src/command/stanza/create.c | crate-command | ported (round 13: local repository only. Writes archive.info/archive.info.copy and backup.info/backup.info.copy through crate-info storage writers with upstream modes, atomic publish and fsync; reads system-id/catalog-version from pg_control; validates existing stanzas and reports corruption with upstream messages. Integration test asserts exact on-disk surface, round-trip through crate-info, pg_control identity, idempotent second run and corruption/not-empty errors. Oracle info and verify accept the written stanza; t1 still stops at backup. round 21B: encrypted stanzas — repo `[cipher]` sub-keys are generated and the info files are written encrypted (format 6 `PGBR006_`, shared/rotated keys), with the 92d0a5ed7bcc passphrase policy (example-prefix rejection at every format, generated-passphrase requirement at format >= 6) verified against the oracle at exit code 32) |
| stanza-delete | src/command/stanza/delete.c | crate-stanza | not-started |
| stanza-upgrade | src/command/stanza/upgrade.c | crate-stanza | not-started |
| backup | src/command/backup/ | crate-command | ported for local online full/diff/incr with defaults (rounds 14-15): start/stop backup point through crate-postgres, manifest build from PGDATA with upstream exclusions, gz copy with raw `checksum` and repo `rck`, prior-backup selection, delta reference logic, manifest/.copy/history/latest, append to backup.info, archive-check/archive-timeout and the post-backup WAL range check. Round 15 adds diff/incr: last full/last-any prior, `<full>_<own>D`/`I` labels, unchanged entries carry `reference`, and backup.info records `backup-type`/`backup-prior`/`backup-reference`. Integration tests cover the full→diff→incr chain and oracle `info`/`verify` accept the repository. bundle, block-incremental, resume and offline/copy backups remain not-started |
| restore | src/command/restore/ | crate-command (restore module) | ported for file materialisation (round 18): `--set`/latest selection, manifest-driven paths/links, full/diff/incr reference resolution, gz/bz2/lz4/zst decompression, encrypted repositories, SHA-1 verification, mode/mtime restoration, default `pg_tblspc` layout and online pg_control checkpoint invalidation. `--type=none` only this round: recovery configuration (`--type`, `--target*`, postgresql.auto.conf/recovery.signal), `--delta`, `--data-only`, link/tablespace remapping and block-delta remain not-started. Acceptance verified with `diff -r` against the oracle for our full backup, our full→diff→incr chain, an oracle-written full backup, and an encrypted oracle repository |
| archive-push | src/command/archive/push/ | crate-archive | not-started |
| archive-get | src/command/archive/get/ | crate-archive | not-started |
| expire | src/command/expire/expire.c | crate-expire | not-started |
| info | src/command/info/info.c | crate-command | ported (round 9a-d: load backup.info/archive.info via crate-info, build db[]/archive[] with u64 system-id, status code 2 "no valid backups", text db(current) block. 7 tests compare against committed fixtures byte-for-byte; t0-info-parity.sh passes empty + stanza fixtures against the live oracle) |
| verify | src/command/verify/ | crate-verify | not-started |
| check | src/command/check/check.c | crate-check | not-started |
| annotate | src/command/annotate/annotate.c | crate-annotate | not-started |
| manifest | src/command/manifest/manifest.c | crate-manifest | not-started |
| repo-get/ls/rm | src/command/repo/ | crate-repo | not-started |
| server (ping/standby) | src/command/server/ | crate-server | not-started |
| start/stop | src/command/control/ | crate-control | not-started |
| help | src/command/help/help.c | crate-help | not-started |
| local/remote roles | src/command/local. src/command/remote | crate-command-core | not-started |

## Features (horizontal)

| Feature | C source | Proof requirement | Status |
|---|---|---|---|
| Full/diff/incr backups | src/command/backup/incr.c.inc | restore parity vs upstream | ported (rounds 14-15, local online defaults). Diff references the last full; incr references the last backup of any type. Round-trip chain verified by the oracle `info` and `verify`. Delta checksum and option compatibility for a backup set are included; bundle/block-incremental/resume remain not-started |
| Block incremental | src/command/backup/blockIncr.c. blockMap.c src/command/restore/blockDelta.c | byte-identical block maps. round-trip | not-started |
| Backup resume | src/command/backup/resume.c.inc | resume after kill. parity | not-started |
| Page checksums | src/command/backup/pageChecksum.c | validate/warn parity | not-started |
| Delta restore | src/command/restore/ | delta mode parity | not-started |
| Tablespaces | src/command/restore/tablespace | remap + links parity | not-started |
| Backup-standby | src/command/backup/db.c.inc | standby discovery parity | not-started |
| Retention policies | src/command/expire | same retention math | not-started |
| Encryption | src/common/format/cipherBlockFormat.c | decrypt upstream repos | ported (round 6. format detection + filter integration. round 20: `info_decrypt_file` reads the format header — `Salted__` (format 5, SHA-1) or `PGBR<nnn><marker>` (format >= 6, digest by format, SHA-256 at 6) — and decrypts the content raw behind the 8-byte header; key ids in the header select the map key. The `[cipher]` subkey for dependent files is the text scheme this checkout's oracle writes (base64 text of 48 bytes derived as text) and, for a 32-byte decoded key, the v2.61 256-bit scheme; `info_cipher_spec_from_sections`/`info_new_load` build the full key map with `cipher-pass-current`/`cipher-pass-rotate`. round 21B: **write path** — `info_file_encrypt` produces `PGBR<nnn>_`/`Salted__` files, `info_archive`/`info_backup` render `[cipher]` (base64 keys at format >= 6) and are encrypted with the repo spec, and `stanza-create` enforces the format-6 generated-passphrase policy. Verified byte-identical against the oracle on a real format-6 encrypted repository (`info` JSON+text and `restore --type=none` tree) and in both write directions (oracle reads our stanza; our `info --output=json` on an oracle stanza is `cmp`-identical). Backup-data/WAL encryption and per-backup-set manifest keys remain not-started) |
| Format constants + format validation | src/common/format/format.c | repoFormatValidate, repoFormatDigest | ported (round 6. 2 tests) |
| Cipher spec map | src/common/format/cipherSpecMap.c | key-id → CipherSpec, pack round-trip | ported (round 6. pack round-trip, log redaction. 4 tests) |
| Compression 4 codecs | src/common/compress | cross-decompress | not-started |
| Hard links | src/info/manifest/link.c.inc | link semantics parity | not-started |
| Custom protocol/TLS/SSH | src/protocol | mixed-version interop | not-started |
| Parallelism (threads) | src/common/fork.c (upstream) | same worker math | not-started |
| async archiving | src/command/archive/push + queue dirs | async queue parity | not-started |
| Point-in-time repo reads | src/command (repo-* read-at options) | versioned storage reads | not-started |
| Fuzz (json/ini/pack) | test/fuzz | fuzz harness passes | not-started |

## Storage drivers

| Driver | C source | Crate | Status |
|---|---|---|---|---|
| posix | src/storage/posix | crate-storage | ported (round 7e. Storage trait + PosixStorage over std::fs. 11 tests. round 10a. write side: `storageNewWrite`/`storageWrite` with gz/bz2/lz4/zst compression filters, atomic temp-file + rename publish, file+dir fsync, mode bits 0600/0640/0750, 10 tests incl. CLI decompress interop) |
| remote (protocol proxy) | src/storage/remote | crate-storage-remote | not-started |
| s3 | src/storage/s3 | crate-storage-s3 | not-started |
| gcs | src/storage/gcs | crate-storage-gcs | not-started |
| azure | src/storage/azure | crate-storage-azure | not-started |
| sftp | src/storage/sftp | crate-storage-sftp | not-started |
| cifs | src/storage/cifs | crate-storage-cifs | not-started |

## Core subsystems

| Subsystem | C source | Crate | Status |
|---|---|---|---|
| Config + codegen + INI parser | build/config.yaml src/config src/common/ini.c | crate-config | ported (round 2: build.rs codegen from config.yaml. 202 options. 22 commands. 11 tests. round 7f: ini parser/writer ported from src/common/ini.c, 6 tests. round 8a: option table by generation — vendored spec/config.yaml, scripts/gen_config_options.py writes src/options.rs with OptionDef and CommandDef structs, 7 integration tests cross-checking config.auto.h and vendored YAML. 24 total tests. round 9c: cfg_parse now assigns values, sources and precedence — command line (ConfigSource::Param) beats stanza beats global beats default; ref/+inherit/+role/-command resolution in the command table; config file loaded through ini.rs into [global]/[stanza] sections. `--output=json` vs `--output=text` produce different output, byte-identical to upstream fixtures) |
| Error codes | build/error.yaml src/common/error | crate-error | ported (round 1. 8 tests) |
| Pack codec | src/common/type/pack.c | crate-pack | ported (round 2. wire format verified against upstream packTest.c golden hex. 11 parity tests + 6 varint unit tests) |
| Types (buffer. list. kvl. variant. json) | src/common/type | crate-types | ported (round 1 buffer+hex. round 7a: String, StringId, List, StringList, KeyValue. round 7b: Variant, Convert, Object, string.h gap. round 7c: JSON parser/writer. round 7d: full encode codec, time/encode string fns, cvtTimeToZ. 90+ tests) |
| Time management | src/common/time.c | crate-system | ported (round 7d: timeMSec, sleep, date/time/tz parts, epochFromParts/epochToParts, cvtTimeToZ in crate-types. 11 tests) |
| Execute process | src/common/exec.c | crate-system | ported (round 7d: Exec struct, execNew, execOpen, execOne. std::process only, no crate-io wrappers. 0 tests due to no fork) |
| RegExp | src/common/regExp.c | crate-system | ported (round 7f: regex subset for 5 patterns used across codebase: ^, $, literal, [0-F], {n}, +. regExpNew/Match/MatchOne/Prefix. 15 tests) |
| IO + filters + compression | src/common/io, src/common/compress | crate-io | ported (round 4: read/write/io/bufferRead/bufferWrite/limitRead/fdRead/fdWrite/fd, 25 tests. round 5a: filter framework, 9 tests. round 5b: gz/bz2/lz4/zst compress+decompress filters, 11 tests. round 17: lz4 uses lzzzz/liblz4 with the signed -5..12 level, HC and `raw` content checksum; decompression still buffers, documented). NOTE: `read_line` uses `String::from_utf8_lossy`, which corrupts non-UTF-8 bytes; crate-io must migrate `read_line`'s return to `crate_types::String` now that the byte-string landed (round 7a). |
| Crypto (hash. cipher) | src/common/crypto | crate-crypto | ported (round 3. ciphertext byte-identical to openssl across 2 digests x 10 lengths. 18 tests) |
| Lock/wait/stat/time | src/common (lock.c etc) | crate-common | not-started |
| Command layer + binary | src/command/command.c | crate-command + pgbackrust | ported (round 9a: cmdInit, cmdBegin, cmdOption, cmdEnd, cmdAsyncExec, cmdInfo. First runnable binary. 8 tests) |
| Postgres interface | src/postgres/interface | crate-postgres | ported (round 11 C1: pg_control reader PG 13-19 (16 verified against committed fixture + live cluster), CRC32C, v3 Unix-socket client with peer auth, server errors verbatim. round 12 C2: `Db` session with `backup_start`/`backup_stop` (`pg_backup_start`/`pg_backup_stop`, version-branched ≤14), parsed `Lsn` struct, `Drop` guard that stops an open backup, `databases()`/`tablespaces()` catalogue walk over `src/db/db.c` queries. 4 lsn + 5 db unit tests; `tests/backup_point.rs` (3) and `tests/catalogue.rs` (2) gated on a live cluster) P2bis (rounds 22E/22F/22D, 2026-11-29/12-01): `src/postgres/interface.h` 23/23 and `src/db/db.h` 11/11 (34/34 complete). `pgPageChecksum` (32 parallel sums, vectors verified against interfaceTest.c), `pgControlFromFile`/`pgControlBufferFromFile`/`pgControlToLog`, `pgVersionCheck`, the WAL readers (`pgWalFromFile`/`pgWalFromBuffer`/`pgWalToLog`), the LSN conversions (`pgLsnToWalSegment`/`pgTimelineFromWalSegment`/`pgLsnRangeToWalSegmentList`), the db-identity predicates, and `Db::ping`/`Db::replay_wait` (5 error messages extracted into pure helpers, byte-checked against dbTest.c) |
| Manifest | src/info/manifest | crate-info (manifest module) | ported (round 7h: ManifestData types, JSON+INI save/load, lookup helpers. round 10b: manifest_new_build walks storage, manifest_save_to_storage writes through StorageWrite with atomic fsync. 23 tests) |
| Info files | src/info | crate-info | ported (round 7g: InfoBackup, InfoArchive, InfoPg data types. INI-based backup.info/archive.info load/save with checksum. JSON-based pgNN.version. 15 tests. round 20: generic `Info` object + the full `src/info/info.c` surface — `infoNewLoad`, cipher map getters/setters, `infoSave`/`infoSaveSection`/`infoSaveValue` and the `infoLoad` error aggregation — plus format-aware encrypted load. `info_backup_load_file`/`info_archive_load_file` now preserve the failure error type through the file + `.copy` retry (a wrong passphrase surfaces as a crypto error, never as `missing stanza data`). 22 handler tests; 66 info tests total) |
| Logging + stack traces | src/common/log.c src/common/stackTrace.c | crate-log | ported (round 1. byte-exact format. 12 tests) |
| Storage interface + helpers | src/storage/storage.c src/storage/helper.c | crate-storage | ported (round 7e. Storage trait, helper wrappers, PosixStorage backend over std::fs. 11 tests) |
| Protocol client/server | src/protocol | crate-protocol | not-started |
| Parallel jobs | src/protocol/parallel* | crate-protocol | not-started |
| Test harness (upstream test suite) | test/src test/fuzz | crate-tests | not-started |

## Port order (recommended. adjust with user approval)

1. crate-error + crate-log + crate-types + pack (foundation)
2. crate-config (codegen from upstream yaml)
3. crate-storage + crate-io + compression filters
4. crate-manifest + crate-info (read ALL versions first. write current)
5. stanza lifecycle + check (first real commands)
6. archive-push/get (async queue)
7. backup full/diff/incr (resume. page checksums)
8. restore (delta. tablespaces. timelines)
9. expire + info + annotate + manifest + repo-* + help + control
10. protocol + parallel (local threads first. then TLS/SSH remote)
11. cloud drivers: s3. gcs. azure. sftp. cifs
12. block incremental + verify
13. fuzz + soak + perf parity lock-in

Each step ends with: all DoD items true. golden files committed. parity vs upstream
binary. mixed-version round-trip. benchmark recorded.

## Upstream sync log (appended by the sync agent. one line per commit on a not-yet-ported crate. no code action)

The port absorbs these when the crate is started. See .upstream/reports/ for the full
classification runs.

### crate-postgres (row: Core subsystems)

- 2026-10-19 · 3ae42b9080df · comment only: version.vendor.h now references `src/include/port/pg_crc32c.h` instead of `pg_crc32.h`. No behavior change. Fetch the header from the new path when porting the CRC32C interface.
- 2026-11-18 · d43655685c61 · **PORTED surface — port plan required (classifier filed the commit PENDING under crate-command).** PostgreSQL 9.6 support removed upstream. Our 9.6-conditional code must go: `PG_VERSION_96 = 90600` and its use in `crates/crate-postgres/src/version.rs` (const + `pg_version_from_str`/`pg_version_to_str`), `pg_wal_path()`/`pg_wal_name()` in `crates/crate-postgres/src/control.rs` (they return `pg_xlog`/`xlog` for < 10 — collapse to the constant `pg_wal`/`wal`, matching upstream's `PG_PATH_PGWAL`), and the `pg_wal_path(PG_VERSION_96) == "pg_xlog"` assertion at control.rs:400. `db.rs` (`db_backup_start_query`, `db_backup_stop_query`, `db_replay_wait`, `db_wal_switch`) keeps the `pg_wal_name`/`pg_lsn_name` indirection only because we still spell the names per version; upstream now hardcodes `pg_walfile_name`/`pg_last_wal_replay_lsn`/`pg_switch_wal`/`checkpoint_lsn`. Also drop the `>= PG_VERSION_10` guards in `db_backup_stop_query` and the `pg_read_all_settings` HINT qualifier (`PG_NAME " >= " PG_VERSION_10_Z` → no suffix in `db_open`). Upstream vectors: `test/src/module/postgres/interfaceTest.c`, `test/src/module/db/dbTest.c`.
- 2026-11-27 · 228203e59548 · **NO CODE ACTION** — changes only `CATALOG_VERSION_NO` in the vendored `version.vendor.h` (202609165 → 202610061) plus the release note. We read the catalog version from `pg_control` at runtime and embed no catalog table, so there is no Rust counterpart.

- 2026-12-01 · 22E `14e4220`, 22F `5a4933f`, 22D `6602001`+`8d663bf`+`4178904` · **P2bis closed — crate-postgres interface parity complete (34/34).** `src/postgres/interface.h` 23/23, `src/db/db.h` 11/11. The five crate-postgres renames stay as permanent parity exceptions (`Db::databases()`/`dbList`, `Db::tablespaces()`/`dbTablespaceList`, `is_valid_page_size()`/`pgPageSizeValid`, `FromStr`/`Display` on `Lsn`) and `dbToLog` stays excepted until the protocol round provides `protocolClientToLog`. **Known gap:** crate-postgres returns `Result<_, String>`, so the upstream error CLASS (AssertError / DbMismatchError / ArchiveTimeoutError) is lost. The message text is byte-exact, the class is not — that distinction is what upstream uses to pick an exit code, so it needs a typed error before the command layer depends on it. Also: 3 checks in the gate had a dead pathspec (`crates/*/src/`) that matched nothing on git 2.43 — the unjustified-`allow`, stub, placeholder-param, unreferenced-pub-fn, unsafe, shell-out, new-test and tolerance checks were all passing on empty input; fixed.
### crate-tests (row: Core subsystems. added 2026-10-19 because upstream now maps doc/CI tooling here)

- 2026-10-19 · a8c1a58116f7 · generate `doc/resource/git-history.cache` from git at build time instead of committing it (removes a 27k-line tracked file).
- 2026-10-19 · bd8f99be00cd · add release-note detail sections for v2.33 through v2.60 plus `release.py` rendering support.
- 2026-10-19 · 050ca9e35442 · add expandable `<details>` blocks to release notes (`release.py`, `render.py`, CSS/JS).
- 2026-10-19 · 1911f5f1744f · end release-note history at the upstream integration commit in CI, so forked/CI builds render a bounded history.
- 2026-10-26 · 7b160af0676d · replace `test/data/filecopy.table.bin` (1MiB binary fixture of PostgreSQL heap pages) with heap pages generated in `test/src/module/performance/storageTest.c` (one int4 column, one row per transaction, pseudo-random values); the generated pages compress within 0.4% of the fixture for gz/lz4/zstd/bz2 and the lint exemption is dropped. No behavior change. Take the generator if and when we port the filter benchmark.
- 2026-10-31 · 31b95870c9da · document that `repo-storage-verify-tls=n` also removes the TLSv1.2 minimum and makes `tls-cipher-12`/`tls-cipher-13` ignored for repository storage connections, and rename that option's label from "Repository Storage Certificate Verify" to "Repository Storage TLS Verify" (`doc/xml/reference.xml` + `test/src/module/command/helpTest.c` only; `build/config.yaml` is unchanged, so no option-table drift). No code action today: the only product surface is `help` text (`--repo-storage-verify-tls  repository storage TLS verify`) and we port no `help` command yet — reproduce that summary string when `help`/`--help` lands in crate-command, alongside the new `repo-cipher-pass` paragraph from 92d0a5ed7bcc.
- 2026-11-14 · a498b2001631 · check only the header and admonition in the admonition help test. No code action: we port no `help` command yet (crate-help is `not-started`). When `help`/`--help` lands, compare only the admonition header + admonition, not the full text, so an unrelated text edit does not break the test.
- 2026-11-14 · 08e0ab99ef20 · check the layout of command help (indentation and columns) rather than the full text. No code action: `help` not ported. Reproduce layout-only assertions when crate-help lands.
- 2026-11-14 · 88421720fd63 · compare only the relevant blocks in option help tests. Same crate-help dependency as the two entries above.
- 2026-11-14 · 92cea06a99c3 · fix intermittent failure in the verify test for an undecryptable copy. Test-only. No code action: `verify` is `not-started` (crate-verify row); carry the test shape when verify lands.
- 2026-11-17 · f365d2eeef7a · release-note history now ends at the local `integration-x.y.z-ci` branch when `PROJECT_VERSION_PATCH != 0`, so a patch-release build does not fail with "no commits found" against a history that stopped at the prior release; `_HISTORY_BRANCH_PATCH = refs/heads/integration-%s-ci` and only the local branch is tried in that case. Touches `doc/lib/command/render/release.py`, `doc/RELEASE.md` and `test/src/module/doc/command/render/release_test.py`. No code action: documentation-build tooling, not a Rust product surface.
- 2026-11-18 · b37ee358596d · move the libgcc-unwinder valgrind false-positive suppression out of the per-vm files (`valgrind.suppress.none`, `valgrind.suppress.rh10`) into the shared `test/src/valgrind.suppress`, loaded for every vm before the vm-specific file; `test/lib/command/test/job.py` now prepends `--suppressions=valgrind.suppress`. Touches the Python test harness and suppression data only. No code action: upstream test-harness tooling, no Rust product surface (crate-tests is not-started).
- 2026-11-19 · f5724dc38459 · show command-specific defaults in the configuration reference: a default that differs by command is listed as `default (restore): y` (commands sharing the option's declared default are not listed). Touches the doc build (`doc/lib/command/build/reference.py`, `doc/xml/reference.xml`) only. No code action: documentation tooling, not a Rust product surface (we port no `help`/reference renderer).
- 2026-11-19 · 4724e118c6eb · combine command-specific option help with the general option help: command-specific help is now additive (may omit name/summary/examples to inherit, or share another command's help), the general help may omit the description when each command has one, and the reference renders general-then-command descriptions under a command subtitle. Touches `build/lib/help/parse.py`, `build/lib/help/render.py`, the doc build and `doc/xml/reference.xml`. No code action today — help/reference rendering is not ported; carry the additive-help contract when `help` lands (crate-help `not-started`).
- 2026-11-19 · 1dd75369bbd8 · typos and grammar in the reference and user guide (`doc/xml/reference.xml`, `doc/xml/user-guide.xml`, `1.25.xml`) plus one help-test string. No code action: documentation text only.
- 2026-11-19 · 04bbdcf9d4cc · add `<commit-link subject="..."/>` to release notes: resolves a commit by subject within the release and prior releases, renders it as a short-hash link, `id` disambiguates duplicate subjects, and an unresolved commit is an error except in an in-development release. Release-note tooling (`doc/xml/release/**`, `release_test.py`) only. No code action.
- 2026-11-27 · e86e5ad8c9ef · drop dotted PostgreSQL version handling from the build and CI: the code generator's `bld_pg_version_num("9.6")->90600` and `_version_no_dot` (`"9.6"->"96"`) helpers are removed so `PG_VERSION_<n>`/version suffixes use the major-only string, and the RHEL/FreeBSD/OmniOS package lists in test-vm build + workflows stop parsing/dropping the dot. Touches `.github/workflows/test-{bsd,illumos}.yml`, `build/lib/postgres/{parse,render}.py`, `test/lib/command/vm/build.py` and their `test/src/module/build/postgres/{parse,render}_test.py` only — no `src/` change. Note the commit keeps dotted handling in `pgVersionFromStr()`/`pgVersionToStr()` (src/postgres/interface.c) and `test/smoke.py` *deliberately*, because repository history and manifests may still contain a dotted version, and a dotted `9.6` must stay readable (R1). No code action today (crate-tests is `not-started`); when the PostgreSQL version parser is ported, keep accepting a dotted `db-version` such as `9.6` even though nothing emits one.
- 2026-12-22 · 7b95e9bee9ed · fix release-note history for a patch release built on a patch release: a patch release whose tag history is empty (because the tag is already in the history of HEAD) is now read from HEAD's history and the release after it ends at the closing commit; the history-cache check no longer throws `IndexError` on an empty tag history and treats such a tag as current. Touches `doc/lib/command/render/release.py` and `test/src/module/doc/command/render/release_test.py` only. No code action: release-note doc tooling, no Rust product surface (crate-tests is `not-started`).

### crate-info (row: Core subsystems. `src/info/` is ported. The commit also touches `src/command/stanza/common.c`, which modules.json maps to crate-command — a crate that does not exist; stanza lives in crate-command/src/stanza.rs)

- 2026-10-26 · 528a84366a15 · format 6 subkeys are now 256 random bits instead of the base64 text of 48 random bytes. The subkey is stored in the info file as base64 and decoded to binary before key derivation; a key whose digest is `sha1` is a migrated format-5 key and stays stored as text. **Read gap closed in rounds 19+20**: the round-19 `info_cipher_spec_from_sections` decode was verified against the real `/tmp/f6` format-6 encrypted repository and found to be the *write* scheme, not the read scheme this checkout's oracle produces: the fixture's subkey is base64 of 48 bytes and the dependent files (manifest, pg_data) decrypt with the **text** as the passphrase, exactly what upstream `4c65010e7` (the local checkout head) does. The reader now accepts both — a non-SHA-1 key whose base64 decodes to exactly 32 bytes derives from the decoded 256 random bits (v2.61, upstream 528a84366a15), and any other key derives from the stored text (this checkout). A malformed base64 key is a `format` error, never a silent fallback. Write side still emits no `[cipher]` section.
- 2026-10-26 · round 20 verified read parity on the real format-6 encrypted repository at `/tmp/f6` (written by the oracle built at 01c269c922), with `cargo build`+`info --output=json|text` and `restore --type=none` byte-identical to `/tmp/pgbr-build/src/pgbackrest` (`cmp`, `diff -r --no-dereference`, 1295 entries). A wrong passphrase now fails loudly: `info` reports status code 99 `[crypto] … unable to flush … HINT: is or was the repo encrypted?` and `restore` exits 95 with the crypto error, never `missing stanza data` / `no backup set found to restore`.

- 2026-11-05 · 44e8804f10f3 · `infoLoad()` reports each distinct error once. The aggregation now collects `"<type>: <message>"` strings into a StringList, skips a duplicate (`strLstExists`), and throws `"%s:\n%s"` with the list joined by `\n`; before this every attempt was appended, so an info file decrypted with the wrong key printed the same `FormatError` twice (once for the file, once for the identical `.copy`). Affects our `info_load` (crates/crate-info/src/info.rs:713), which still appends unconditionally and builds the header separately. Error text is a read-compatibility surface: `info`/`restore` against a wrong-passphrase repository must print the upstream aggregate. Upstream vectors: test/src/module/info/infoTest.c (same error twice -> once; four mixed with one repeat -> repeat dropped).
- 2026-11-18 · d43655685c61 · **PORTED surface — port plan required (classifier filed the commit PENDING under crate-command).** PostgreSQL 9.6 support removed upstream. Our 9.6-conditional logic must go: `const PG_VERSION_96: u32 = 90600` in `crates/crate-info/src/manifest.rs:88` and `crates/crate-info/src/info_pg.rs:17`, the `pg_version >= 90600` branches at manifest.rs:579 and info_pg.rs:400, and the `PG_PATH_PGWAL`/`PG_PATH_PGXACT` path handling (upstream's `manifestNewBuild` no longer threads a `manifestWalName`; it inlines `MANIFEST_TARGET_PGDATA "/" PG_PATH_PGWAL` and always uses `pg_wal`, so the `pg_xlog` branch in our manifest path logic is dead). **Read-compatibility caveat (R1):** info files written by pgBackRest ≤ 2.60 for a 9.6 cluster still carry `db-version="9.6"` and `9.6-N` archive ids. Removing the 9.6 code path must not make those repositories unreadable — keep parsing an arbitrary `db-version` string (the tests that load `db-version="9.6"` and `9.6-1` archive ids in `tests/info_files.rs`, `tests/manifest.rs` must stay green), even as we stop *emitting* 9.6-specific paths. Confirm with an oracle-written 9.6 info fixture if one exists. Upstream vectors: `test/src/module/info/manifestTest.c`, `test/src/module/info/infoArchiveTest.c`, `test/src/module/info/infoPgTest.c`.

### crate-config (row: Core subsystems. `src/common/ini.c` is implemented in crate-config/src/ini.rs; modules.json maps `src/common/` to crate-common, which is not a crate we have)

- 2026-11-05 · 44e8804f10f3 · the ini parser masks a line that contains a control character other than tab (or `0x7F`) as `<binary data>` in every error that echoes the line, and drops the JSON sub-error for such a line so the message is `invalid JSON value at line N '<binary data>'` with no `: <json error>` tail. This is what makes a wrong-passphrase info file readable in logs instead of dumping random bytes. Our `ini.rs` prints `line.log_text()`, i.e. `String::from_utf8_lossy`, which emits the raw control byte (crates/crate-config/src/ini.rs:106, 119, 149, 162, 194, 210, 233). Needs an `ini_line_error` helper (tab passes, UTF-8 passes, other control/`0x7F` -> `<binary data>`). Upstream vectors: test/src/module/common/iniTest.c, including `k\xC3\xA9y\twith tab` still shown verbatim so the UTF-8 case is not masked.

### crate-common (row: Core subsystems. modules.json maps `src/common/` here, but there is no crate-common — `src/common/io/` is crate-io, `src/common/encode.c` is crate-types, etc.)

- 2026-11-14 · ac13a75b8300 · fix excessive memory use by the memory context free list. **No action by design**: AGENTS.md forbids memContext emulation (scoped lifetimes/arenas replace it), so the free-list fix has no Rust counterpart. Recorded only so a future `src/common/type` allocation port does not regress the intent.

### crate-storage-sftp (row: Storage drivers. `src/storage/sftp/` is not started; there is no crate-storage-sftp yet — the ledger row is `not-started`)

- 2026-11-10 · 82c0182fb56f · **PENDING — absorb when the SFTP driver is written.** `storageSftpConnFree` now increments a connection id, and each read (read.c) and write (write.c) handle stores the id it was opened on. `storageReadSftp`/`storageWriteSftp` throw `unable to read '<name>': connection was lost` / `unable to write '<nameTmp>': connection was lost` when the handle's id no longer matches the storage's; `storageReadSftpClose` silently skips the close on a stale handle, while `storageWriteSftpClose` throws `STORAGE_ERROR_WRITE_CLOSE ": connection was lost"` because unwritten data may not have reached the server. Root cause: a reconnect frees the libssh2 session while other handles are still open on it, so the next use reads freed memory (hit by a block-incremental restore, which holds the next file's handle open in the multi-read while super blocks are read). The Rust driver must model the same connection-generation check on read/write/close once SFTP lands — a stale handle is a retryable error, never a use-after-free. Upstream vectors: `test/src/module/storage/sftpTest.c` (`read open reconnects after the connection is lost`, `write open reconnects after the connection is lost`).
- 2026-11-14 · c9e228293967 · fix SFTP `io-timeout` while server keepalives are arriving (a keepalive must reset the activity deadline, not be counted as a stalled session). **Absorb when the SFTP driver is written** — the Rust timeout/keepalive accounting must reproduce this.
- 2026-11-14 · cf3b424a40db · reconnect SFTP storage after a failed send during open. **Absorb with the connection-generation model from 82c0182fb56f**: a send/open failure on a stale connection retries once on a fresh session.
- 2026-11-14 · a74da1d6b35a · reconnect SFTP storage after an open times out. Same connection-generation retry contract; upstream vectors `test/src/module/storage/sftpTest.c` (`open reconnects after the connection is lost`).

### crate-command (row: Commands. backup/restore/stanza-create are ported here; modules.json now maps every src/command/ path to crate-command — the stale crate-backup / crate-restore / crate-stanza names were repaired in 46e4399)

- 2026-11-10 · 8c9c1900e946 · block-incremental restore: close the super block read before freeing it. `restoreFile` (`src/command/restore/file.c.inc:313`) now calls `ioReadClose(storageReadIo(superBlockRead))` before `storageReadFree(superBlockRead)`. No code action today — our `crates/crate-command/src/restore.rs` has no block-delta branch yet (block-incremental/block-delta is `not-started`, see the ledger restore row), so there is no super-block read to leak. Carry the requirement into the block-delta round: every super block read must be closed before it is freed, because the SFTP read driver only closes its server-side handle on an explicit close, so a free-without-close leaks a handle per read and can exhaust the server's open-file limit. This is R2-relevant only over SFTP (our posix path closes on drop). Companion fix: 82c0182fb56f (crate-storage-sftp).

- 2026-10-26 · 7320d787e91e · stop storing the backup sub-passphrase where it outlives the backup. `backup.history` manifests are written from the in-memory manifest with `manifestCipherSpecSet(manifest, NULL)` instead of being copied from `backup.manifest`, and restore saves its PGDATA manifest copy with the spec cleared, taking a `cipherSpecDupP` of the spec at load so clearing the copy cannot free the backup's own spec. We write no `[cipher]` section into any manifest (crate-info/src/manifest.rs:611 `manifest_save`, and `ManifestData` has no cipher spec field), so `backup.history` is already clean by construction. Carry two requirements into delta restore (not-started): the PGDATA `backup.manifest` copy must be saved without the passphrase, and the in-memory spec must stay a distinct object from the one used to decrypt files. Related R2 gap found while reading this commit: our manifests carry no `[cipher]`, so an upstream restore of a PgBackRust-written encrypted backup would have no sub-pass for the data files. Backup encryption is not-started; flag this when it lands.
- 2026-11-14 · 66351527593f · **mixed commit — touches PORTED surfaces (classifier filed it PENDING because it also edits not-started commands).** Adds `src/info/helper.c`: `infoArchiveRepoIdx()`/`infoBackupRepoIdx()` load archive.info/backup.info per repo on first use and cache them until the config is reloaded (`cfgInitTotal()` guards rediscovery); saves now go only through the helper and always target the repository the info was loaded from. `infoBackupSaveFile`/`infoArchiveSaveFile` are removed from the public headers and `infoBackupLoadFileReconstruct()` becomes `infoBackupReconstruct(infoBackup, storage)` (reconstruct an already-loaded info). The helper also calls `cfgRepoFormatSet()` when backup.info loads, so the repo format is set for every command that loads backup.info (previously only expire), moving format-gated option errors earlier. **No code action today**, but do NOT treat it as noise: when the info/command layer next moves, our `crate_info::info_backup_load_file_reconstruct` caller in crate-command (expire/restore/annotate paths) must become "load once, reconstruct in place", saves must be routed to the load repository, and `cfg_repo_format_set` must fire on backup.info load rather than only in expire. Upstream vectors: `test/src/module/info/helperTest.c` (new), `test/src/module/command/{annotate,backup,restore,expire}Test.c`.
- 2026-11-14 · b49e758fe52f · fix `annotate` saving backup.info to the default repository (it must target the stanza's repository, not `repo1`). No code action: `annotate` is `not-started` (crate-annotate row). Carry the multi-repo targeting requirement when annotate is ported.
- 2026-11-18 · 0fc158c3c905 · Linux builds now define `_GNU_SOURCE` instead of `_POSIX_C_SOURCE=200809L`, so Linux-specific declarations (`O_DIRECT`, `statx()`, `preadv2()`, `pwritev2()`, `environ`) are visible; `parse.h`/`report.c` adjusted for the `unistd.h` `environ` declaration. Files: `meson.build`, `src/config/parse.h`, `src/command/check/report.c` (`check` is not-started). **No Rust action needed**: AGENTS.md's POSIX syscall layer already reaches `O_DIRECT`/`statx`/`preadv2`/`pwritev2` through `rustix`/`std`, so the C feature-test macro has no counterpart here. INFRA-like build change; recorded only.
- 2026-11-18 · d43655685c61 · **mixed commit — PENDING by classifier (edits not-started `check`/`archive`/`verify`) but it touches the PORTED crates crate-postgres and crate-info.** Removes all PostgreSQL 9.6 logic (policy: support five EOL versions). `PG_VERSION_WAL_RENAME`, `pgLsnName()`, `pgWalName()`, `pgWalPath()`, `pgXactPath()` are deleted; paths become the `PG_PATH_PGWAL`/`PG_PATH_PGXACT` defines and every query uses the `wal`/`lsn` function names directly. `db.c` drops the per-version `pg_%sfile_name`/`pg_switch_%s` indirection and the `pg_read_all_settings` ">= 10" HINT qualifier. `manifestNewBuild` loses `manifestWalName` and inlines `MANIFEST_TARGET_PGDATA "/" PG_PATH_PGWAL`. See the crate-postgres / crate-info entries below for the port plan; do not treat as noise.
- 2026-11-19 · ade74042adca · **mixed commit — PENDING by classifier (edits not-started `check` and `stanza-upgrade`) but it EDITS THE PORTED stanza passphrase policy and changes its message bytes.** `stanzaCipherPassCheck(repoIdx, format, action)` now warns instead of erroring when `action == NULL`. The error HINT changed at both sites: the example-prefix branch and the format >= 6 branch now end `HINT: generate a passphrase from at least 256 random bits, e.g. with 'openssl rand -base64 32'.` where they used to say `HINT: generate a passphrase with 'openssl rand -base64 32'.` Our ported text (`crates/crate-command/src/stanza.rs:374` example-prefix, `:390` format >= 6) still carries the old HINT, so the round-21B byte-for-byte differential against the oracle is now stale. Port plan: give the shared check an `action: Option<&str>`, emit the new HINTs, re-run the stanza-create differential (message + exit 32) plus `t0-info-parity.sh`; carry the warn path (`option '%s' should not be the example passphrase from the documentation` / `should be at least 256 random bits encoded as hex, base64, or base64url at repository format 6 or higher`, both with the new HINT and ` and change it with stanza-rekey.`) and the `!repo-cipher-pass-old` guard into `check`/`stanza-upgrade` when they land. `check` warns in the `repo-cipher-pass-old` branch it already has and otherwise calls the shared check. Upstream vectors: `test/src/module/command/stanzaTest.c`, `checkTest.c`.
- 2026-11-19 · 1eefc207e82a · **PORTED surface — port plan required.** Preserve block incremental info only when the prior file has a block map (also lands in `src/info/manifest/manifest.c`, i.e. crate-info). Behavior: in `manifestBuildIncr`, the prior file's `blockIncrSize`/`blockIncrChecksumSize`/`blockIncrMapSize` are copied **only when `filePrior.blockIncrMapSize != 0`**; otherwise keep the build-time values when the file will be copied, and zero `blockIncrSize`/`blockIncrChecksumSize` when it will not (`!file.copy`). The completion ASSERT becomes `(blockIncrSize == 0 && blockIncrChecksumSize == 0 && blockIncrMapSize == 0) || (blockIncrSize > 0 && blockIncrChecksumSize > 0 && (blockIncrMapSize > 0 || file.copy))`. Our `manifest_build_incr` (crates/crate-info/src/manifest.rs:2985) still copies the three block-incr fields **unconditionally** inside the `if file_size_equal || file_block_incr_preserve` block (lines 3090-3092) — the pre-fix shape. Fix: gate those three copies on `pf.block_incr_map_size != 0`, and zero `block_incr_size`/`block_incr_checksum_size` when the prior has no map and the file will not be copied. Impact is currently latent on the write side (our backups write no block maps — block-incremental backup is `not-started`), but the prior-manifest read path can be reached, so port it with the crate-info change. Companion command-layer edits have no counterpart yet: `src/command/backup/file.c.inc` relaxes the no-op ASSERT to `blockIncrMapPriorFile == NULL || blockIncrMapSize == 0` and `process.c.inc` zeroes `blockIncrSize`/`blockIncrChecksumSize` + `manifestFileUpdate` on `backupCopyResultNoOp` when `blockIncrSize != 0 && blockIncrMapSize == 0`; our crate-command/src/backup.rs has no block-incremental copy path (`not-started`, no `blockIncrMapPriorFile`), so carry both into the block-incremental round. Upstream vectors: `test/src/module/info/manifestTest.c` (new `pg_data/block-incr-same-size` non-incr prior keeps `bi:1,size:6`, and `block-incr-same-size-map` prior-with-map below block size keeps `bim:31,repo-size:37`), `test/src/module/command/backupTest.c` (`block-incr-add-same` / `block-incr-add-change` / `block-incr-same-below`). Tests to rerun: add the two manifest vectors to crates/crate-info/tests/manifest.rs; crates/crate-command/tests/* backup chain; the full→diff→incr golden round-trip both directions.
- 2026-11-19 · 65701a880405 · **PORTED by classifier but no code action.** Documents option dependencies in the reference and command help: option help gains a `depend` field rendered as `valid with: repo-type=s3` (and `valid with (backup): online=y` when only some commands), a command entry only moves an option to the command section when the command has its own help for it. Touches `src/command/help/help.c`, `build/lib/help/render.py`, `doc/lib/command/build/reference.py`, `doc/xml/reference.xml`. We port no `help` command (crate-help `not-started`), so nothing to change today; carry the `depend` field and the command-section rule when help lands.
- 2026-12-07 · ae5a1413ede8 · **PORTED surface (crate-command) — no code action today; requirement carried into the recovery-configuration round.** Fix `restore` when `--target-timeline` equals the backup timeline. Behavior: `timelineVerify()` (src/command/restore/timeline.c) now returns `bool` — `true` when the target timeline is a *number* equal to the backup timeline — and `cmdRestore` (src/command/restore/restore.c:69) sets `cfgOptTargetTimeline` to `current` (`RECOVERY_TARGET_TIMELINE_CURRENT`) when it returns true, because PostgreSQL requires a history file for a numeric `recovery_target_timeline` other than 1 and `expire` can have removed the oldest timeline's history file. Our `crates/crate-command/src/restore.rs` implements only `--type=none` (restore.rs:74-80 explicitly refuses recovery configuration) and has no `timelineVerify`/timeline module at all, so the changed surface is `not-started`. Carry into the recovery-configuration round: `timelineVerify` returns bool (number-equal-to-backup case), the `cmdRestore` caller rewrites the option to `current`, plus the doc note (reference.xml) that a target timeline equal to the backup is set to `current`. Upstream vectors: `test/src/module/command/restoreTest.c` (`timelineVerify()` `TEST_RESULT_BOOL` true for `"1"`/`"0x10"` same-as-backup, false otherwise, and the `--target-timeline=1` end-to-end case asserting `cfgOptionStr(cfgOptTargetTimeline) == "current"`). Tests to rerun when implemented: a crate-command restore test asserting the option is rewritten to `current`, and the restore golden/differential both directions.
- 2026-12-07 · e54a47eb05ad · expire history files by the timeline of the oldest retained WAL, not the timeline of the archive-retention backup. `removeExpiredArchive` (src/command/expire/expire.c:806-890) tracks `historyExpireTimeline` = timeline of the oldest backup with an archive start, lowered to the `--archive-expire-before` timeline when that segment is earlier, and expires history files with `strSubN(historyFile, 0, 8) <= historyExpireTimeline` (was `<` against `backupArchiveStart`). No code action: `expire` is `not-started` (no `crates/crate-command/src/expire.rs`). Carry the `historyExpireTimeline` computation and the `<=` comparison into the expire round. Upstream vectors: `test/src/module/command/expireTest.c`.
- 2026-11-19 · 17fd7c4c45e5 · render block incremental info in the `manifest` command only when a map exists — checks `blockIncrMapSize != 0` instead of `blockIncrSize != 0`, so an earlier-version manifest with a block-incremental size but no map no longer displays a zero map size or fails `--filter` reading the missing map. No code action: our `manifest` command is `not-started` (ledger). Carry the map-size check into the manifest renderer.
- 2026-12-12 · 6c3f272c7e59 · expire must not remove `backup.history` manifests of current backups: `removeExpiredArchive` (src/command/expire/expire.c) no longer deletes a whole `backup.history/<year>` path when that year holds a manifest still listed in backup.info — it now removes the year's other manifests one at a time and keeps the year path. No code action: `expire` is `not-started` (crate-expire, no `crates/crate-command/src/expire.rs`). Carry into the expire round. Upstream vectors: `test/src/module/command/expireTest.c`.
- 2026-12-12 · ba3677864504 · expire backup.history with multiple repositories: `removeExpiredArchive` now expires each repository's `backup.history` manifests based on the manifests **on that repository**, instead of walking only the first configured repository (manifests that existed only on another repo were never removed). No code action: `expire` is `not-started` (crate-expire). Carry the per-repository manifest set into the expire round. Upstream vectors: `test/src/module/command/expireTest.c`.

### Release context carried forward (INFRA, no action today)

- 2e1c4f2ba727 · v2.60.0 "Page Checksum Errors and Object Store Prefetch". Release notes state that `restore` now errors (not warns) on invalid page checksums and `expire` refuses to expire when the oldest retained backup would contain checksum errors. Option `checksum-page-error` is per-command: backup=false, restore=true, expire=true. Our vendored `crates/crate-config/spec/config.yaml` already matches upstream at 202. options, so no config drift. The three defaults must be reproduced when crate-restore and crate-expire are ported (ledger row "Page checksums").
- 328d7dd27f3b · begin v2.61.0 development (version string only). The 2.60.0 release notes carry `release-note version="2.61.0"` entries for format-6 SHA-256 key derivation, archive key rotation and 256-bit subkeys, so those are 2.61.0 features that were developed during the 2.60 cycle and did not ship in 2.60.0.

### crate-types (row: Core subsystems. `src/common/encode.c` is implemented in crate-types/src/encode.rs; modules.json maps `src/common/` to crate-common, which is not a crate we have)

- 2026-11-03 · 92d0a5ed7bcc · **base64url decode is implemented** (upstream had `ASSERT_MSG("unsupported")`). `decode_to_bin`/`decode_to_bin_size` now accept unpadded `A-Za-z0-9-_` and return the upstream errors verbatim: `base64url size N is not valid` for a 1-mod-4 remainder, `base64url invalid character found at position N` for `+`, `/`, `=` or any byte outside the alphabet. Validation runs before any output is written, and `-`/`_` are rejected by the standard base64 decoder while `+`/`/` are rejected by the base64url one — the C lookup tables, not a shared fallback. The eleven upstream vectors from `test/src/module/common/encodeTest.c` are in `crates/crate-types/tests/types.rs`, including the 2- and 3-character unpadded groups and the non-ASCII case, plus a round trip over every prefix of the fixture. This is the dependency Round B (`stanza-create` passphrase policy) needs; nothing else changes because no caller decoded base64url before.
- 2026-10-26 · 01c269c922ec · base64 and hex decode tables are now indexed with `uint8_t` instead of `(int)` of a plain `char`. Upstream bug: on signed-char platforms a byte >= 0x80 produced a negative index, an out-of-bounds read past the table, and validation could then accept an invalid character. Our code cannot express the bug — `hex_value` (crate-types/src/encode.rs:75) and `b64_value` (:188) take `u8` and return `None`/`-1` for anything outside the ASCII alphabet — so we already emit the upstream post-fix message and position. Verified against the real crate: `decode_to_bin(Base64, [0x63,0xc3,0xa9,0x3d])` -> "base64 invalid character found at position 1"; `decode_to_bin(Hex, [0x63,0xc3])` -> "hex invalid character found at position 1". The two upstream regression cases were added in round 19 (`base64_decode_rejects_high_bit_char` / `hex_decode_rejects_high_bit_char` in crates/crate-types/tests/types.rs) and assert the exact upstream messages, so a future refactor cannot reintroduce the out-of-bounds read (upstream test/src/module/common/encodeTest.c:101 and :224).

### Classification note (2026-10-26 — tooling, needs user approval to fix)

The daily classifier reported PORTED: 0 for this batch. Three of the four PENDING commits touch ported crates. Cause: `.upstream/modules.json` statuses are stale (crate-info, crate-types, crate-io, crate-error, crate-crypto, crate-storage, crate-postgres all still say `pending` despite being ported in the ledger), and the command paths map to crate names that do not exist (`crate-backup`, `crate-restore`, `crate-stanza`), because backup/restore/stanza-create landed inside crate-command. Net effect: any change to a ported command, info file, type, IO, crypto or storage module is silently filed as PENDING and never surfaces a port plan. Fix is data-only: refresh the `status` fields and point the command patterns at `crate-command`. Not applied without approval.

**RESOLVED — 2026-10-26 (46e4399) then 2026-11-27 (b453a47).** 46e4399 refreshed the `status` fields
and pointed the command patterns at `crate-command` (the entry above is kept as the incident record).
The second half of the defect survived it: `classify()` returned the kind of the **first** matching
file, so a commit that edits both a not-started command and a ported crate was filed PENDING and
never raised a port plan. b453a47 gives `classify()` the precedence SECURITY > PORTED > PENDING >
INFRA, so the ported touch always surfaces. Replayed over the 45 commits ending at `8a4119022064`,
this reclassifies `d43655685c61` (PG 9.6 removal), `ade74042adca` (stanza passphrase HINT),
`66351527593f` (info helper) and `0fc158c3c905` from PENDING to PORTED.

### Format 6 repository read (verified 2026-10-26, `1d6db10`)

Format 6 changes three things at once, and only one of them was in the sync report:

1. **Cipher header.** Encrypted files begin with `PGBR<nnn><marker>` instead of `Salted__` — the
   header replaces the magic at the same 8 bytes, so the salt still starts at offset 8. Marker `_`
   means the file uses the current key, `K` means a length byte and a key id follow.
2. **Digest.** Format 6 derives with SHA-256; format 5 stays SHA-1. Proven by decrypting a real
   repository's info file both ways: `-md sha256` yields `[backrest] backrest-format=6`, `-md sha1`
   yields noise.
3. **Subkeys** are 256 random bits stored as base64 and decoded before derivation (round 19).

Verified against a repository written by pgBackRest 2.61-devel (`--repo1-format=6`, aes-256-cbc),
not a synthetic fixture:

- `info --output=json` is **byte-identical** to the devel binary's (`cmp`, no diff).
- `restore --type=none` produces **1,294 entries, zero differences** (`diff -r --no-dereference`)
  against the devel binary's restore of the same repository.
- A wrong passphrase reports status code 99 and "other", as upstream does. The message text differs
  (ours reports the padding failure, upstream reports the parse error the garbage decrypts into);
  both are loud, neither degrades to `missing stanza data`. That degradation was a real bug fixed
  in the same commit.

Unencrypted format 6 already worked and still does. Round 21B makes `stanza-create` write format 6
repositories too: the info files are now encrypted (header + repo pass), so both directions of the
format-6 write/read surface are covered for the stanza lifecycle. Dependent-file encryption
(backup data, WAL) and the 2.61.0 per-backup-set manifest keys remain not-started.

## Round 21B (2026-11-05) — encrypted stanza creation (upstream 92d0a5ed7bcc)

### crate-command (row: Commands)

- `cipher_spec_gen` (mirrors `src/command/stanza/common.c:19-50`): no cipher type → none spec; format >= 6
  uses 256 random bits as the pass; format < 6 uses the base64 text of 48 random bytes. Digest is
  `repo_format_digest(format)`.
- `cipher_pass_generated` (create.c:48-119) + the `stanza-create` passphrase policy (create.c:177-205):
  an encrypted stanza refuses the documentation example passphrase at every format, and at format >= 6
  refuses any passphrase that does not decode (hex, then base64, then base64url — the base64url path
  depends on round A) to >= 32 bytes of non-text bytes with >= 16 distinct byte values and >= 16
  distinct adjacent-byte deltas. The checks run after the not-empty-directory check and before any
  spec is generated, so a rejected stanza leaves the repo untouched. Messages and exit code 32
  (`OptionInvalidValueError`) match the oracle byte-for-byte.
- `pg_validate` (common.c:53-80) reads `pg_control` from `pg-path` (offline path).
- Differential (oracle `840ffebf`, 2.61.0dev): ours `stanza-create` → oracle `info` + `verify` exit 0;
  oracle `stanza-create` → our `info --output=json` byte-identical (`cmp`); `12345678`/`x` rejected
  with exit 32 at format 6 and accepted at format 5, example prefix rejected with exit 32 at both
  formats, empty repo directories after every rejection.
- **Console-text residual:** the error *message text* and exit code match the oracle
  byte-for-byte, but our binary renders errors as `ERROR: {message}` on stderr while upstream emits
  `P00   ERROR: [032]: {message}` on **stdout** through its log system. The command-layer
  renderer (round 9a) is out of scope for this round; the differential comparison above asserts
  message text and exit code.

### crate-config (row: Core subsystems)

- `cfg_cipher_spec_main_idx(repo_idx)` (config.c:1094-1128) returns a `crate_crypto::CipherSpec` built
  from `repo[N]-cipher-type` / `repo[N]-cipher-pass` with digest **0** (the file's format decides the
  digest). No cipher type → none spec. One spec per repo; no global sharing. The `CipherSpec`
  placeholder in crate-config is deleted; crate-config gained a workspace-internal dependency on
  crate-crypto.

### crate-info (row: Core subsystems)

- cipher-aware write path: `InfoArchive`/`InfoBackup` carry a real `CipherSpecMap` (addendum
  2026-11-05 — the `[cipher]` section IS a map keyed by id at format >= 6, so the state is stored as
  a map, never a flattened `Option<CipherSpec>`). `save_to_bytes` renders `[cipher]` through the
  shared `info_save` engine: plain `cipher-pass` string before format 6 (exactly one key, digest
  sha1), `{"<id>":{"digest":"<name>","key":"<base64>"}}` + `cipher-pass-current` (+
  `cipher-pass-rotate`) at format >= 6, non-SHA-1 keys base64-encoded on write and decoded on load
  (info.c:482-489 / :240-254, upstream 528a84366a15). The saved bytes are encrypted with the repo
  spec (`PGBR<nnn>_` header, salt at offset 8, digest by format; `Salted__` at format 5) and the
  **same ciphertext** is written to `file` and `file.copy` (infoArchive.c:375-380). `info_archive_cipher_rotate`
  adds the next key id at format >= 6 and sets the rotation time. Key rotation beyond the first
  (expire/backup call sites) is not wired in this round.
- **NOT DONE (addendum, user-approved 2026-11-05):** label-keyed resolution and per-backup-set key
  generation (upstream `00fa22131a3e`, 2.61.0dev) — each full backup set carries its own manifest
  key by label prefix and `stanza-create` at format >= 6 no longer creates a shared key. Our
  format-6 writer emits the shared `"0"` key for the manifest; post-`00fa22131a3e` upstream reads
  that repository correctly (no label key found, `"0"` present, fallback to it). Per-backup-set key
  separation is a security property we do not have yet; it lands with backup encryption. Read-side
  label resolution is a separate round (needs a multi-set fixture from an oracle at `65a32af7`).
