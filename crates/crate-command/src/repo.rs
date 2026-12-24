//! PgBackRust port of pgBackRest's repository inspection commands
//! (`src/command/repo/get.c`, `ls.c`, `rm.c`) and their shared path helper
//! (`src/command/repo/common.c`).
//!
//! Three commands read and manipulate the repository by path rather than by stanza:
//!
//! - [`cmd_storage_list`] — `repo-ls`: list a path, or describe a single file/link/path,
//!   in text or JSON, honouring `--filter`, `--sort` and `--recurse`.
//! - [`cmd_storage_get`] — `repo-get`: copy a repository file to stdout, decrypting it with
//!   the passphrase the file's location implies (unless `--raw`).
//! - [`cmd_storage_remove`] — `repo-rm`: remove a file, or a path with `--recurse`.
//!
//! All three call [`repo_path_is_valid`] first: the path must be relative to the repository or
//! an absolute path underneath it, may not contain `//`, and a trailing `/` is stripped.
//!
//! # Assumptions (AGENTS.md section 5)
//!
//! - **Regular expressions.** Upstream compiles `--filter` with POSIX ERE. The workspace's
//!   [`crate_system::reg_exp`] engine implements a subset, and its constructor panics on an
//!   unbalanced class or a trailing escape. [`compile_filter`] rejects the patterns the engine
//!   cannot parse as a `format` error (`Invalid regular expression`, code 29), which is the
//!   upstream error for an invalid expression; a pattern the engine silently treats as literal
//!   (e.g. `*`) still only ever affects `repo-ls` output, never a repository artifact.
//! - **`repo-get` and compression.** Upstream applies no decompression on the read path, so a
//!   `.gz` object comes back as its stored bytes; that is reproduced here (the reference binary
//!   returns the gzip stream unchanged).
//! - **Prior passphrase.** `cfgCipherSpecMain()` carries an old passphrase for rekeyed info
//!   files. The config layer's [`cfg_cipher_spec_main_idx`] has no such field, matching the rest
//!   of the command layer, so a file encrypted with a rotated-old pass is not opened.

use std::io::Write as _;

use crate_config::config::{
    cfg_cipher_spec_main_idx, cfg_command_param, cfg_option_bool, cfg_option_group_idx_default,
    cfg_option_idx_display, cfg_option_idx_str, cfg_option_idx_str_id, cfg_option_idx_test,
    cfg_option_seq, cfg_option_str_null,
};
use crate_config::{ConfigOption, ConfigOptionGroup};
use crate_crypto::decrypt_one_shot;
use crate_crypto::spec::{CIPHER_TYPE_NONE, CipherSpec};
use crate_error::{Error, Result, error_type};
use crate_format::cipher_block_format::{
    cipher_block_format_filter_group_read_add, cipher_block_format_filter_group_read_add_map,
};
use crate_format::cipher_spec_map::{
    CIPHER_SPEC_MAP_ID_DEFAULT, CipherSpecMap, cipher_spec_map_get,
};
use crate_info::info_archive::info_archive_load_file;
use crate_info::info_backup::{info_backup_cipher_spec_manifest, info_backup_load_file};
use crate_info::manifest::manifest_load_file_cipher;
use crate_io::filter_group::FilterGroup;
use crate_storage::posix::PosixStorage;
use crate_storage::storage::{FileType, InfoLevel, Storage, StorageInfo};
use crate_system::reg_exp::{RegExp, reg_exp_match, reg_exp_new};
use crate_types::Buffer;
use crate_types::json::json_from_var;
use crate_types::variant::var_new_str_z;

/// `STORAGE_REPO_ARCHIVE` — the archive directory at the top of the repository.
const ARCHIVE_PATH: &str = "archive";
/// `STORAGE_REPO_BACKUP` — the backup directory at the top of the repository.
const BACKUP_PATH: &str = "backup";
/// `INFO_ARCHIVE_FILE`.
const INFO_ARCHIVE_FILE: &str = "archive.info";
/// `INFO_BACKUP_FILE`.
const INFO_BACKUP_FILE: &str = "backup.info";
/// `BACKUP_MANIFEST_FILE`.
const BACKUP_MANIFEST_FILE: &str = "backup.manifest";
/// `BACKUP_PATH_HISTORY` — the history directory under `backup/<stanza>`.
const BACKUP_PATH_HISTORY: &str = "backup.history";
/// `BACKUP_LINK_LATEST` — the informational link to the latest backup set.
const BACKUP_LINK_LATEST: &str = "latest";
/// `INFO_COPY_EXT` — the suffix of the copy of an info file.
const INFO_COPY_EXT: &str = ".copy";
/// `CFGOPTVAL_OUTPUT_JSON` — the sequence of `json` in the `output` allow-list.
const CFGOPTVAL_OUTPUT_JSON: u32 = 1;
/// `sortOrderDesc` — the sequence of `desc` in the `sort` allow-list.
const SORT_DESC: u32 = 2;

/// The default repository index (`cfgOptionGroupIdxDefault(cfgOptGrpRepo)`).
fn repo_idx() -> usize {
    cfg_option_group_idx_default(ConfigOptionGroup::Repo)
}

/// The configured base path of the default repository (`repo[N]-path`).
fn repo_path() -> String {
    cfg_option_idx_str(ConfigOption::RepoPath, repo_idx())
}

/// A repository storage rooted at the configured path. `write` selects
/// `storageRepoWrite()` over `storageRepo()`.
///
/// Resolves the driver through the storage helper table (`storage_repo_idx`), so a repository
/// declared `repo-type=cifs` is served by the CIFS driver and every other type falls back to the
/// built-in POSIX driver exactly as upstream `storageRepoGet()` does.
fn repo_storage(write: bool) -> Result<PosixStorage> {
    crate_storage::helper::storage_repo_idx(repo_idx(), write)
}

/// The absolute path `storagePathP` builds for `path` under `base`.
fn storage_abs(base: &str, path: &str) -> String {
    if path.starts_with('/') {
        path.to_string()
    } else if base == "/" {
        format!("/{path}")
    } else {
        format!("{base}/{path}")
    }
}

/// `strPath()` when the input is known to end with `/`: strip the final separator, keeping a
/// lone `/` intact (common.c:26-28).
fn strip_trailing_slash(path: &str) -> &str {
    match path.strip_suffix('/') {
        Some("") => "/",
        Some(stripped) => stripped,
        None => path,
    }
}

/// Validate a repository path, mirroring `repoPathIsValid()` (common.c:14-76).
///
/// The path may not contain `//`; a trailing `/` is stripped; an absolute path must equal the
/// repository base or fall underneath it, in which case the relative part is returned. A
/// relative path is returned unchanged.
///
/// # Errors
/// `param-invalid` when the path contains `//` or an absolute path is outside the repository.
pub fn repo_path_is_valid(path: &str) -> Result<String> {
    if path.contains("//") {
        return Err(Error::throw(
            error_type("param-invalid"),
            format!("path '{path}' cannot contain //"),
        ));
    }

    let path = strip_trailing_slash(path);
    let base = repo_path();

    if path.starts_with('/') {
        // Exactly the repo path means the relative path is empty.
        if path == base {
            return Ok(String::new());
        }

        // Else the file path must begin with the repo path.
        if base != "/" && !path.starts_with(&format!("{base}/")) {
            return Err(Error::throw(
                error_type("param-invalid"),
                format!("absolute path '{path}' is not in base path '{base}'"),
            ));
        }

        // Get the relative part of the path/file.
        let start = if base == "/" { 1 } else { base.len() + 1 };
        Ok(path[start..].to_string())
    } else {
        Ok(path.to_string())
    }
}

// ── repo-ls ─────────────────────────────────────────────────────────────────────────────────────

/// Does `label` begin with a full backup label? `backupRegExpP(.full, .differential, .incremental,
/// .noAnchorEnd)` with the optional diff/incr group means the first 16 bytes are what matter
/// (`src/command/backup/common.c:81-135`).
fn backup_label_matches_prefix(label: &str) -> bool {
    let bytes = label.as_bytes();
    if bytes.len() < 16 {
        return false;
    }

    bytes[..8].iter().all(u8::is_ascii_digit)
        && bytes[8] == b'-'
        && bytes[9..15].iter().all(u8::is_ascii_digit)
        && bytes[15] == b'F'
}

/// Compile `--filter`, or return the upstream error for an unusable expression.
///
/// # Errors
/// `format` (`Invalid regular expression`) when the engine cannot parse the expression.
fn compile_filter(expression: Option<&str>) -> Result<Option<RegExp>> {
    match expression {
        None => Ok(None),
        Some(expr) => {
            if !engine_can_parse(expr) {
                return Err(Error::throw(
                    error_type("format"),
                    "Invalid regular expression",
                ));
            }
            Ok(Some(reg_exp_new(&crate_types::String::from_std_str(expr))))
        }
    }
}

/// Whether the workspace regular-expression engine can parse `expr` without panicking.
///
/// Mirrors the grammar in `crate_system::reg_exp`: an escape must be followed by a character, a
/// character class must be terminated, and `+`/`{n}` must follow an atom.
fn engine_can_parse(expr: &str) -> bool {
    let bytes = expr.as_bytes();
    let mut idx = 0;
    let mut prev_atom = false;

    while idx < bytes.len() {
        match bytes[idx] {
            b'\\' => {
                if idx + 1 >= bytes.len() {
                    return false;
                }
                idx += 2;
                prev_atom = true;
            }
            b'[' => {
                let mut end = idx + 1;
                if end < bytes.len() && bytes[end] == b'^' {
                    end += 1;
                }
                if end < bytes.len() && bytes[end] == b']' {
                    end += 1;
                }
                while end < bytes.len() && bytes[end] != b']' {
                    end += 1;
                }
                if end >= bytes.len() {
                    return false;
                }
                idx = end + 1;
                prev_atom = true;
            }
            b'+' => {
                if !prev_atom {
                    return false;
                }
                idx += 1;
                prev_atom = false;
            }
            b'{' => {
                if !prev_atom {
                    return false;
                }
                idx += 1;
                let mut found = false;
                while idx < bytes.len() && bytes[idx] != b'}' {
                    if !bytes[idx].is_ascii_digit() {
                        return false;
                    }
                    found = true;
                    idx += 1;
                }
                if idx >= bytes.len() || !found {
                    return false;
                }
                idx += 1;
                prev_atom = false;
            }
            _ => {
                idx += 1;
                prev_atom = true;
            }
        }
    }

    true
}

/// JSON-quote a string with `jsonFromVar(VARSTR(...))`.
fn json_quote(value: &str) -> String {
    json_from_var(Some(&var_new_str_z(value.as_bytes()))).log_text()
}

/// Render one `StorageInfo` in the text or JSON form `storageListRenderInfo()` uses
/// (ls.c:22-78).
fn render_info(info: &StorageInfo, json: bool, out: &mut String) {
    let name = info.name.as_deref().unwrap_or("");

    if !json {
        out.push_str(name);
        out.push('\n');
        return;
    }

    out.push_str(&json_quote(name));
    out.push_str(":{\"type\":\"");
    out.push_str(match info.file_type {
        FileType::File => "file",
        FileType::Link => "link",
        FileType::Path => "path",
        FileType::Special => "special",
    });
    out.push('"');

    if info.file_type == FileType::File {
        out.push_str(&format!(",\"size\":{}", info.size));
        out.push_str(&format!(",\"time\":{}", info.time_modified));
        if let Some(version_id) = &info.version_id {
            out.push_str(&format!(",\"version\":{}", json_quote(version_id)));
        }
    }

    if info.file_type == FileType::Link {
        out.push_str(&format!(
            ",\"destination\":{}",
            json_quote(info.link_destination.as_deref().unwrap_or(""))
        ));
    }

    out.push('}');
}

/// One frame of the storage iterator stack (`StorageIteratorInfo`, iterator.c:35-41).
struct ItrFrame {
    /// Relative sub-path the entries are under, or `None` for the root list.
    path_sub: Option<String>,
    /// The listed entries.
    list: Vec<StorageInfo>,
    /// Current index in the list.
    idx: usize,
    /// Skip reading path content on the next visit (descending sort).
    path_content_skip: bool,
}

/// Iterator over a repository path, porting `storageItrNew()`/`storageItrMore()`
/// (iterator.c:112-243) over the local `info_list` driver call.
struct StorageItr<'a> {
    storage: &'a PosixStorage,
    path: String,
    recurse: bool,
    sort_order: u32,
    reg_exp: Option<RegExp>,
    stack: Vec<ItrFrame>,
    returned_next: bool,
    info_next: Option<StorageInfo>,
}

impl<'a> StorageItr<'a> {
    /// Create an iterator, mirroring `storageItrNew()`. A missing root path yields an empty
    /// iterator rather than an error (ls.c:169-172 does not request an error on missing).
    fn new(
        storage: &'a PosixStorage,
        path: &str,
        recurse: bool,
        sort_order: u32,
        reg_exp: Option<RegExp>,
    ) -> Result<Self> {
        let mut this = Self {
            storage,
            path: path.to_string(),
            recurse,
            sort_order,
            reg_exp,
            stack: Vec::new(),
            returned_next: true,
            info_next: None,
        };
        let _ = this.path_add(None)?;
        Ok(this)
    }

    /// List a sub-path, sort it and push it on the stack. Mirrors `storageItrPathAdd()`
    /// (iterator.c:53-108).
    ///
    /// Returns `(exists, content)`.
    fn path_add(&mut self, path_sub: Option<&str>) -> Result<(bool, bool)> {
        let list_path = match path_sub {
            Some(sub) => format!("{}/{}", self.path, sub),
            None => self.path.clone(),
        };

        // A missing path has no list (`storageInterfaceListP` returns NULL for ENOENT).
        if !self
            .storage
            .info(&list_path, InfoLevel::Type, false)?
            .exists
        {
            return Ok((false, false));
        }

        let mut list = self.storage.info_list(&list_path, InfoLevel::Detail)?;

        if list.is_empty() {
            return Ok((true, false));
        }

        // Sort if requested (`storageLstSort`, list.c:437-452).
        if self.sort_order != 0 {
            list.sort_by(|a, b| {
                a.name
                    .as_deref()
                    .unwrap_or("")
                    .cmp(b.name.as_deref().unwrap_or(""))
            });
            if self.sort_order == SORT_DESC {
                list.reverse();
            }
        }

        self.stack.push(ItrFrame {
            path_sub: path_sub.map(str::to_string),
            list,
            idx: 0,
            path_content_skip: false,
        });

        Ok((true, true))
    }

    /// Advance to the next entry, mirroring `storageItrMore()` (iterator.c:146-243).
    fn advance(&mut self) -> Result<bool> {
        if !self.returned_next {
            return Ok(true);
        }

        while !self.stack.is_empty() {
            let top = self.stack.len() - 1;
            let mut broke = false;

            while self.stack[top].idx < self.stack[top].list.len() {
                let mut info = self.stack[top].list[self.stack[top].idx].clone();

                if let Some(sub) = self.stack[top].path_sub.clone() {
                    info.name = Some(format!("{}/{}", sub, info.name.as_deref().unwrap_or("")));
                }

                let name = info.name.clone().unwrap_or_default();
                let skip = self.stack[top].path_content_skip;
                let path_content = info.file_type == FileType::Path
                    && self.recurse
                    && !skip
                    && self.path_add(Some(&name))?.1;
                self.stack[top].path_content_skip = false;

                if let Some(reg_exp) = &self.reg_exp {
                    if !reg_exp_match(reg_exp, &crate_types::String::from_std_str(&name)) {
                        // Path content may match even when the path does not.
                        if path_content {
                            self.stack[top].idx += 1;
                            broke = true;
                            break;
                        }
                        self.stack[top].idx += 1;
                        continue;
                    }
                }

                // Descending sort outputs the path after its content.
                if path_content && self.sort_order == SORT_DESC {
                    self.stack[top].path_content_skip = true;
                    broke = true;
                    break;
                }

                self.returned_next = false;
                self.stack[top].idx += 1;
                self.info_next = Some(info);
                return Ok(true);
            }

            // Free the list when it is exhausted and still on top. If a path was pushed, its list
            // is on top now, so this wait is required (iterator.c:224-232).
            if !broke
                && self.stack[top].idx >= self.stack[top].list.len()
                && top == self.stack.len() - 1
            {
                self.stack.pop();
            }
        }

        Ok(false)
    }

    /// Whether another entry is available, mirroring `storageItrMore()`.
    fn more(&mut self) -> Result<bool> {
        self.advance()
    }

    /// Take the current entry, mirroring `storageItrNext()`.
    fn next(&mut self) -> StorageInfo {
        self.returned_next = true;
        self.info_next.take().expect("next() called without more()")
    }
}

/// Execute `repo-ls`, mirroring `cmdStorageList()`/`storageListRender()` (ls.c:80-190).
///
/// # Errors
/// `param-invalid` for more than one path, any error from [`repo_path_is_valid`], and `format`
/// for an invalid `--filter`.
pub fn cmd_storage_list() -> Result<()> {
    let storage = repo_storage(false)?;
    let params = cfg_command_param();

    let path = match params.len() {
        1 => Some(repo_path_is_valid(&params[0])?),
        0 => None,
        _ => {
            return Err(Error::throw(
                error_type("param-invalid"),
                "only one path may be specified",
            ));
        }
    };

    let json = cfg_option_seq(ConfigOption::Output) == CFGOPTVAL_OUTPUT_JSON;
    let expression = cfg_option_str_null(ConfigOption::Filter);
    let reg_exp = compile_filter(expression.as_deref())?;
    let sort = cfg_option_seq(ConfigOption::Sort);
    let recurse = cfg_option_bool(ConfigOption::Recurse);

    let rel = path.unwrap_or_default();
    let mut out = String::new();

    if json {
        out.push('{');
    }

    // Check if this is a file (ls.c:155-166).
    let info = storage.info(&rel, InfoLevel::Detail, false)?;

    if info.exists && info.file_type == FileType::File {
        let abs = storage_abs(&repo_path(), &rel);
        let matches = match &reg_exp {
            None => true,
            Some(re) => reg_exp_match(re, &crate_types::String::from_std_str(&abs)),
        };
        if matches {
            let mut file_info = info;
            file_info.name = Some(".".to_string());
            render_info(&file_info, json, &mut out);
        }
    } else {
        let mut first = true;

        // The path is always reported as existing in JSON so its content is not confused with a
        // storage that will not return a path.
        let dot_matches = match &reg_exp {
            None => true,
            Some(re) => reg_exp_match(re, &crate_types::String::from_std_str(".")),
        };
        if json && dot_matches {
            let dot = StorageInfo {
                name: Some(".".to_string()),
                level: InfoLevel::Detail,
                exists: true,
                file_type: FileType::Path,
                size: 0,
                time_modified: 0,
                version_id: None,
                mode: 0,
                user_id: 0,
                group_id: 0,
                user: None,
                group: None,
                link_destination: None,
            };
            render_info(&dot, json, &mut out);
            first = false;
        }

        let mut itr = StorageItr::new(&storage, &rel, recurse, sort, reg_exp)?;
        while itr.more()? {
            let entry = itr.next();
            if !first && json {
                out.push(',');
            } else {
                first = false;
            }
            render_info(&entry, json, &mut out);
        }
    }

    if json {
        out.push('}');
        out.push('\n');
    }

    // Ignore write errors: output is commonly piped to `head`, which closes the pipe early.
    let _ = std::io::stdout().write_all(out.as_bytes());
    Ok(())
}

// ── repo-get ────────────────────────────────────────────────────────────────────────────────────

/// How a repository file must be decrypted before it is written out.
enum DecryptMode {
    /// Info file with a format header, opened by one passphrase (`cipherBlockFormatFilterGroupReadAdd`).
    Info(CipherSpec),
    /// WAL/dependent file whose key id is in its header (`cipherBlockFormatFilterGroupReadAddMap`).
    Map(CipherSpecMap),
    /// A bare cipher block (`cipherBlockFilterGroupAdd`).
    Plain(CipherSpec),
}

/// The main cipher spec's passphrase as the info-file reader wants it (`cfgCipherSpecMain()`).
fn main_cipher_pass(spec: &CipherSpec) -> Option<Vec<u8>> {
    if spec.cipher_type() == CIPHER_TYPE_NONE {
        None
    } else {
        Some(spec.pass().to_vec())
    }
}

/// The default key of an info-file cipher map, or the none spec when there are no keys
/// (`infoCipherSpec()`, info.c:557-568).
fn info_default_spec(map: &CipherSpecMap) -> Result<CipherSpec> {
    if map.is_empty() {
        return Ok(CipherSpec::none());
    }
    Ok(cipher_spec_map_get(map, CIPHER_SPEC_MAP_ID_DEFAULT)?.clone())
}

/// Determine how to decrypt `file`, mirroring the passphrase pattern in `storageGetProcess()`
/// (get.c:73-176).
///
/// # Errors
/// `option-invalid-value` when the `stanza` option disagrees with the path or when no passphrase
/// can be determined, plus any info/manifest load error.
fn determine_decrypt(file: &str, repo_idx: usize, storage: &PosixStorage) -> Result<DecryptMode> {
    let base = repo_path();
    let main_spec = cfg_cipher_spec_main_idx(repo_idx);
    let pass = main_cipher_pass(&main_spec);

    let parts: Vec<&str> = file.split('/').collect();
    let mut cipher_spec: Option<CipherSpec> = None;
    let mut cipher_spec_map: Option<CipherSpecMap> = None;
    let mut file_is_info = false;

    if parts.len() > 2 {
        let stanza = parts[1];

        if let Some(stanza_opt) = cfg_option_str_null(ConfigOption::Stanza) {
            if stanza != stanza_opt {
                return Err(Error::throw(
                    error_type("option-invalid-value"),
                    format!(
                        "stanza name '{}' given in option doesn't match the given path",
                        cfg_option_idx_display(ConfigOption::Stanza, repo_idx)
                    ),
                ));
            }
        }

        // Archive path.
        if parts[0] == ARCHIVE_PATH {
            if !file.ends_with(INFO_ARCHIVE_FILE)
                && !file.ends_with(&format!("{INFO_ARCHIVE_FILE}{INFO_COPY_EXT}"))
            {
                let info_file = format!("{ARCHIVE_PATH}/{stanza}/{INFO_ARCHIVE_FILE}");
                let abs = storage_abs(&base, &info_file);
                let info = info_archive_load_file(&abs, pass.as_deref())?;
                cipher_spec_map = Some(info.cipher_spec_map);
            } else {
                cipher_spec = Some(main_spec.clone());
                file_is_info = true;
            }
        }

        // Backup path.
        if parts[0] == BACKUP_PATH {
            cipher_spec = Some(main_spec.clone());

            if !file.ends_with(INFO_BACKUP_FILE)
                && !file.ends_with(&format!("{INFO_BACKUP_FILE}{INFO_COPY_EXT}"))
            {
                let info_file = format!("{BACKUP_PATH}/{stanza}/{INFO_BACKUP_FILE}");
                let abs = storage_abs(&base, &info_file);
                let info = info_backup_load_file(&abs, pass.as_deref())?;

                let mut backup_label = parts[2].to_string();
                let history = backup_label == BACKUP_PATH_HISTORY;

                if history {
                    backup_label = file.rsplit('/').next().unwrap_or(file).to_string();
                } else if backup_label == BACKUP_LINK_LATEST {
                    // The latest link's destination is the backup label (`storageInfoP` at detail
                    // level exposes the link destination).
                    let latest = format!("{BACKUP_PATH}/{stanza}/{BACKUP_LINK_LATEST}");
                    if let Ok(info) = storage.info(&latest, InfoLevel::Detail, false) {
                        if let Some(dest) = info.link_destination {
                            backup_label = dest;
                        }
                    }
                }

                let cipher_spec_manifest = if backup_label_matches_prefix(&backup_label) {
                    info_backup_cipher_spec_manifest(&info, &backup_label)?
                } else {
                    info_default_spec(&info.cipher_spec_map)?
                };

                if !history
                    && !file.ends_with(BACKUP_MANIFEST_FILE)
                    && !file.ends_with(&format!("{BACKUP_MANIFEST_FILE}{INFO_COPY_EXT}"))
                {
                    let manifest_file = format!(
                        "{BACKUP_PATH}/{stanza}/{}/{}",
                        parts[2], BACKUP_MANIFEST_FILE
                    );
                    let abs = storage_abs(&base, &manifest_file);
                    let manifest = manifest_load_file_cipher(&abs, &cipher_spec_manifest)?;
                    cipher_spec = Some(manifest.cipher_spec()?);
                } else {
                    cipher_spec = Some(cipher_spec_manifest);
                }
            } else {
                file_is_info = true;
            }
        }
    }

    if cipher_spec.is_none() && cipher_spec_map.is_none() {
        return Err(Error::throw(
            error_type("option-invalid-value"),
            format!("unable to determine cipher passphrase for '{file}'"),
        ));
    }

    if file_is_info {
        Ok(DecryptMode::Info(cipher_spec.expect("info file spec")))
    } else if let Some(map) = cipher_spec_map {
        Ok(DecryptMode::Map(map))
    } else {
        Ok(DecryptMode::Plain(cipher_spec.expect("plain spec")))
    }
}

/// Decrypt `data` according to `mode`.
fn decrypt_bytes(data: &[u8], mode: &DecryptMode) -> Result<Vec<u8>> {
    match mode {
        DecryptMode::Info(spec) => decrypt_format(data, spec),
        DecryptMode::Map(map) => decrypt_format_map(data, map),
        DecryptMode::Plain(spec) => {
            if spec.cipher_type() == CIPHER_TYPE_NONE {
                Ok(data.to_vec())
            } else {
                decrypt_one_shot(spec.pass(), spec.digest(), data)
            }
        }
    }
}

/// Run a `cipherBlockFormat` read filter over `data` with one passphrase.
fn decrypt_format(data: &[u8], spec: &CipherSpec) -> Result<Vec<u8>> {
    let mut group = FilterGroup::new();
    cipher_block_format_filter_group_read_add(&mut group, spec);
    run_decrypt_group(group, data)
}

/// Run a `cipherBlockFormat` read filter over `data` using a key map.
fn decrypt_format_map(data: &[u8], map: &CipherSpecMap) -> Result<Vec<u8>> {
    let mut group = FilterGroup::new();
    cipher_block_format_filter_group_read_add_map(&mut group, map);
    run_decrypt_group(group, data)
}

/// Drive a read filter group over a whole buffer, mirroring the read side of `ioCopyP`.
fn run_decrypt_group(mut group: FilterGroup, data: &[u8]) -> Result<Vec<u8>> {
    if group.is_empty() {
        return Ok(data.to_vec());
    }

    group.open();
    let mut out = Buffer::new(data.len().saturating_mul(2).saturating_add(64 * 1024));
    group.process(Some(&Buffer::from_bytes(data)), &mut out)?;
    group.process(None, &mut out)?;
    if group.input_same() {
        return Err(Error::throw(
            error_type("assert"),
            "cipher filter output exceeded the read buffer",
        ));
    }
    group.close();
    Ok(out.bytes().to_vec())
}

/// Execute `repo-get`, mirroring `cmdStorageGet()`/`storageGetProcess()` (get.c:20-245).
///
/// Returns 0 when the file was written and 1 when it was missing and `--ignore-missing` was set.
///
/// # Errors
/// `param-required` when no source file is given, `file-missing` when the file does not exist,
/// `option-invalid-value` when the cipher passphrase cannot be determined, and any read/crypto
/// error.
pub fn cmd_storage_get() -> Result<i32> {
    let repo_idx = repo_idx();
    let storage = repo_storage(false)?;
    let params = cfg_command_param();

    if params.len() != 1 {
        return Err(Error::throw(
            error_type("param-required"),
            "source file required",
        ));
    }

    let file = repo_path_is_valid(&params[0])?;
    let raw = cfg_option_bool(ConfigOption::Raw);
    let ignore_missing = cfg_option_bool(ConfigOption::IgnoreMissing);
    let abs = storage_abs(&repo_path(), &file);

    // Determine the decryption only when the file is encrypted and not requested raw.
    let mut decrypt: Option<DecryptMode> = None;
    if !raw {
        let cipher_type = if cfg_option_idx_test(ConfigOption::RepoCipherType, repo_idx) {
            cfg_option_idx_str_id(ConfigOption::RepoCipherType, repo_idx)
        } else {
            CIPHER_TYPE_NONE
        };

        if cipher_type != CIPHER_TYPE_NONE {
            let mut missing = false;
            if ignore_missing {
                missing = !storage.exists(&file)?;
            }
            if !missing {
                decrypt = Some(determine_decrypt(&file, repo_idx, &storage)?);
            }
        }
    }

    // Open the source, mirroring `ioReadOpen()` with `ignoreMissing`.
    let exists = storage.exists(&file)?;
    if !exists {
        if ignore_missing {
            return Ok(1);
        }
        return Err(Error::throw(
            error_type("file-missing"),
            format!("unable to open missing file '{abs}' for read"),
        ));
    }

    let stored = storage.open_read(&file, 0, None)?;

    let output = match decrypt {
        Some(mode) => decrypt_bytes(&stored, &mode)?,
        None => stored,
    };

    // Ignore write errors (broken pipe when the output is piped to `head`).
    let _ = std::io::stdout().write_all(&output);
    Ok(0)
}

// ── repo-rm ─────────────────────────────────────────────────────────────────────────────────────

/// Execute `repo-rm`, mirroring `cmdStorageRemove()` (rm.c:14-55).
///
/// # Errors
/// `param-invalid` for more than one path, `option-invalid` when a non-empty path is removed
/// without `--recurse`, and any storage error.
pub fn cmd_storage_remove() -> Result<()> {
    let storage = repo_storage(true)?;
    let params = cfg_command_param();

    let path = match params.len() {
        1 => Some(repo_path_is_valid(&params[0])?),
        0 => None,
        _ => {
            return Err(Error::throw(
                error_type("param-invalid"),
                "only one path may be specified",
            ));
        }
    };

    let rel = path.unwrap_or_default();
    let info = storage.info(&rel, InfoLevel::Detail, false)?;

    if info.exists && info.file_type == FileType::File {
        storage.remove_file(&rel, false)?;
    } else {
        let recurse = cfg_option_bool(ConfigOption::Recurse);

        if !recurse {
            let list = storage
                .info_list(&rel, InfoLevel::Exists)
                .unwrap_or_default();
            if !list.is_empty() {
                return Err(Error::throw(
                    error_type("option-invalid"),
                    "recurse option must be used to delete non-empty path",
                ));
            }
        }

        storage.remove_dir(&rel, recurse)?;
    }

    Ok(())
}
