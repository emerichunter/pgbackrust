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
| Postgres interface | src/postgres/interface | crate-postgres | ported (round 11 C1: pg_control reader PG 13-19 (16 verified against committed fixture + live cluster), CRC32C, v3 Unix-socket client with peer auth, server errors verbatim. round 12 C2: `Db` session with `backup_start`/`backup_stop` (`pg_backup_start`/`pg_backup_stop`, version-branched ≤14), parsed `Lsn` struct, `Drop` guard that stops an open backup, `databases()`/`tablespaces()` catalogue walk over `src/db/db.c` queries. 4 lsn + 5 db unit tests; `tests/backup_point.rs` (3) and `tests/catalogue.rs` (2) gated on a live cluster) |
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

### crate-tests (row: Core subsystems. added 2026-10-19 because upstream now maps doc/CI tooling here)

- 2026-10-19 · a8c1a58116f7 · generate `doc/resource/git-history.cache` from git at build time instead of committing it (removes a 27k-line tracked file).
- 2026-10-19 · bd8f99be00cd · add release-note detail sections for v2.33 through v2.60 plus `release.py` rendering support.
- 2026-10-19 · 050ca9e35442 · add expandable `<details>` blocks to release notes (`release.py`, `render.py`, CSS/JS).
- 2026-10-19 · 1911f5f1744f · end release-note history at the upstream integration commit in CI, so forked/CI builds render a bounded history.
- 2026-10-26 · 7b160af0676d · replace `test/data/filecopy.table.bin` (1MiB binary fixture of PostgreSQL heap pages) with heap pages generated in `test/src/module/performance/storageTest.c` (one int4 column, one row per transaction, pseudo-random values); the generated pages compress within 0.4% of the fixture for gz/lz4/zstd/bz2 and the lint exemption is dropped. No behavior change. Take the generator if and when we port the filter benchmark.
- 2026-10-31 · 31b95870c9da · document that `repo-storage-verify-tls=n` also removes the TLSv1.2 minimum and makes `tls-cipher-12`/`tls-cipher-13` ignored for repository storage connections, and rename that option's label from "Repository Storage Certificate Verify" to "Repository Storage TLS Verify" (`doc/xml/reference.xml` + `test/src/module/command/helpTest.c` only; `build/config.yaml` is unchanged, so no option-table drift). No code action today: the only product surface is `help` text (`--repo-storage-verify-tls  repository storage TLS verify`) and we port no `help` command yet — reproduce that summary string when `help`/`--help` lands in crate-command, alongside the new `repo-cipher-pass` paragraph from 92d0a5ed7bcc.

### crate-info (row: Core subsystems. `src/info/` is ported. The commit also touches `src/command/stanza/common.c`, which modules.json maps to crate-command — a crate that does not exist; stanza lives in crate-command/src/stanza.rs)

- 2026-10-26 · 528a84366a15 · format 6 subkeys are now 256 random bits instead of the base64 text of 48 random bytes. The subkey is stored in the info file as base64 and decoded to binary before key derivation; a key whose digest is `sha1` is a migrated format-5 key and stays stored as text. **Read gap closed in rounds 19+20**: the round-19 `info_cipher_spec_from_sections` decode was verified against the real `/tmp/f6` format-6 encrypted repository and found to be the *write* scheme, not the read scheme this checkout's oracle produces: the fixture's subkey is base64 of 48 bytes and the dependent files (manifest, pg_data) decrypt with the **text** as the passphrase, exactly what upstream `4c65010e7` (the local checkout head) does. The reader now accepts both — a non-SHA-1 key whose base64 decodes to exactly 32 bytes derives from the decoded 256 random bits (v2.61, upstream 528a84366a15), and any other key derives from the stored text (this checkout). A malformed base64 key is a `format` error, never a silent fallback. Write side still emits no `[cipher]` section.
- 2026-10-26 · round 20 verified read parity on the real format-6 encrypted repository at `/tmp/f6` (written by the oracle built at 01c269c922), with `cargo build`+`info --output=json|text` and `restore --type=none` byte-identical to `/tmp/pgbr-build/src/pgbackrest` (`cmp`, `diff -r --no-dereference`, 1295 entries). A wrong passphrase now fails loudly: `info` reports status code 99 `[crypto] … unable to flush … HINT: is or was the repo encrypted?` and `restore` exits 95 with the crypto error, never `missing stanza data` / `no backup set found to restore`.

- 2026-11-05 · 44e8804f10f3 · `infoLoad()` reports each distinct error once. The aggregation now collects `"<type>: <message>"` strings into a StringList, skips a duplicate (`strLstExists`), and throws `"%s:\n%s"` with the list joined by `\n`; before this every attempt was appended, so an info file decrypted with the wrong key printed the same `FormatError` twice (once for the file, once for the identical `.copy`). Affects our `info_load` (crates/crate-info/src/info.rs:713), which still appends unconditionally and builds the header separately. Error text is a read-compatibility surface: `info`/`restore` against a wrong-passphrase repository must print the upstream aggregate. Upstream vectors: test/src/module/info/infoTest.c (same error twice -> once; four mixed with one repeat -> repeat dropped).

### crate-config (row: Core subsystems. `src/common/ini.c` is implemented in crate-config/src/ini.rs; modules.json maps `src/common/` to crate-common, which is not a crate we have)

- 2026-11-05 · 44e8804f10f3 · the ini parser masks a line that contains a control character other than tab (or `0x7F`) as `<binary data>` in every error that echoes the line, and drops the JSON sub-error for such a line so the message is `invalid JSON value at line N '<binary data>'` with no `: <json error>` tail. This is what makes a wrong-passphrase info file readable in logs instead of dumping random bytes. Our `ini.rs` prints `line.log_text()`, i.e. `String::from_utf8_lossy`, which emits the raw control byte (crates/crate-config/src/ini.rs:106, 119, 149, 162, 194, 210, 233). Needs an `ini_line_error` helper (tab passes, UTF-8 passes, other control/`0x7F` -> `<binary data>`). Upstream vectors: test/src/module/common/iniTest.c, including `k\xC3\xA9y\twith tab` still shown verbatim so the UTF-8 case is not masked.

### crate-command (row: Commands. backup/restore/stanza-create are ported here; modules.json now maps every src/command/ path to crate-command — the stale crate-backup / crate-restore / crate-stanza names were repaired in 46e4399)

- 2026-10-26 · 7320d787e91e · stop storing the backup sub-passphrase where it outlives the backup. `backup.history` manifests are written from the in-memory manifest with `manifestCipherSpecSet(manifest, NULL)` instead of being copied from `backup.manifest`, and restore saves its PGDATA manifest copy with the spec cleared, taking a `cipherSpecDupP` of the spec at load so clearing the copy cannot free the backup's own spec. We write no `[cipher]` section into any manifest (crate-info/src/manifest.rs:611 `manifest_save`, and `ManifestData` has no cipher spec field), so `backup.history` is already clean by construction. Carry two requirements into delta restore (not-started): the PGDATA `backup.manifest` copy must be saved without the passphrase, and the in-memory spec must stay a distinct object from the one used to decrypt files. Related R2 gap found while reading this commit: our manifests carry no `[cipher]`, so an upstream restore of a PgBackRust-written encrypted backup would have no sub-pass for the data files. Backup encryption is not-started; flag this when it lands.

### Release context carried forward (INFRA, no action today)

- 2e1c4f2ba727 · v2.60.0 "Page Checksum Errors and Object Store Prefetch". Release notes state that `restore` now errors (not warns) on invalid page checksums and `expire` refuses to expire when the oldest retained backup would contain checksum errors. Option `checksum-page-error` is per-command: backup=false, restore=true, expire=true. Our vendored `crates/crate-config/spec/config.yaml` already matches upstream at 202. options, so no config drift. The three defaults must be reproduced when crate-restore and crate-expire are ported (ledger row "Page checksums").
- 328d7dd27f3b · begin v2.61.0 development (version string only). The 2.60.0 release notes carry `release-note version="2.61.0"` entries for format-6 SHA-256 key derivation, archive key rotation and 256-bit subkeys, so those are 2.61.0 features that were developed during the 2.60 cycle and did not ship in 2.60.0.

### crate-types (row: Core subsystems. `src/common/encode.c` is implemented in crate-types/src/encode.rs; modules.json maps `src/common/` to crate-common, which is not a crate we have)

- 2026-11-03 · 92d0a5ed7bcc · **base64url decode is implemented** (upstream had `ASSERT_MSG("unsupported")`). `decode_to_bin`/`decode_to_bin_size` now accept unpadded `A-Za-z0-9-_` and return the upstream errors verbatim: `base64url size N is not valid` for a 1-mod-4 remainder, `base64url invalid character found at position N` for `+`, `/`, `=` or any byte outside the alphabet. Validation runs before any output is written, and `-`/`_` are rejected by the standard base64 decoder while `+`/`/` are rejected by the base64url one — the C lookup tables, not a shared fallback. The eleven upstream vectors from `test/src/module/common/encodeTest.c` are in `crates/crate-types/tests/types.rs`, including the 2- and 3-character unpadded groups and the non-ASCII case, plus a round trip over every prefix of the fixture. This is the dependency Round B (`stanza-create` passphrase policy) needs; nothing else changes because no caller decoded base64url before.
- 2026-10-26 · 01c269c922ec · base64 and hex decode tables are now indexed with `uint8_t` instead of `(int)` of a plain `char`. Upstream bug: on signed-char platforms a byte >= 0x80 produced a negative index, an out-of-bounds read past the table, and validation could then accept an invalid character. Our code cannot express the bug — `hex_value` (crate-types/src/encode.rs:75) and `b64_value` (:188) take `u8` and return `None`/`-1` for anything outside the ASCII alphabet — so we already emit the upstream post-fix message and position. Verified against the real crate: `decode_to_bin(Base64, [0x63,0xc3,0xa9,0x3d])` -> "base64 invalid character found at position 1"; `decode_to_bin(Hex, [0x63,0xc3])` -> "hex invalid character found at position 1". The two upstream regression cases were added in round 19 (`base64_decode_rejects_high_bit_char` / `hex_decode_rejects_high_bit_char` in crates/crate-types/tests/types.rs) and assert the exact upstream messages, so a future refactor cannot reintroduce the out-of-bounds read (upstream test/src/module/common/encodeTest.c:101 and :224).

### Classification note (2026-10-26 — tooling, needs user approval to fix)

The daily classifier reported PORTED: 0 for this batch. Three of the four PENDING commits touch ported crates. Cause: `.upstream/modules.json` statuses are stale (crate-info, crate-types, crate-io, crate-error, crate-crypto, crate-storage, crate-postgres all still say `pending` despite being ported in the ledger), and the command paths map to crate names that do not exist (`crate-backup`, `crate-restore`, `crate-stanza`), because backup/restore/stanza-create landed inside crate-command. Net effect: any change to a ported command, info file, type, IO, crypto or storage module is silently filed as PENDING and never surfaces a port plan. Fix is data-only: refresh the `status` fields and point the command patterns at `crate-command`. Not applied without approval.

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
