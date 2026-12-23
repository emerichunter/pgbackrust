//! PgBackRust port of pgBackRest `src/command/check/report.c`.
//!
//! # Parity
//! - `check_report` — render the `check --report` document, the `{"cfg":{"env":…,"file":…}}`
//!   object the command writes to stdout (`checkReport()`).
//! - `check_report_config_val` — render one option value and its `warn` (`checkReportConfigVal()`).
//! - `check_report_config_env` — render the `PGBACKREST_*` environment (`checkReportConfigEnv()`).
//! - `check_report_config_file` — render the parsed config file (`checkReportConfigFile()`).
//!
//! The rendering is byte-for-byte: compact JSON, keys ascending (the order
//! [`JsonWrite`](crate_types::json::JsonWrite) enforces, matching `jsonWriteKey`), a secure
//! option shown as `<name>`, and an unknown/negated/reset option shown with a `warn` member.

use crate_config::ini::{
    Ini, ini_get, ini_get_list, ini_section_key_is_list, ini_section_key_list, ini_section_list,
};
use crate_config::parse::{
    CfgParseOptionParam, cfg_parse_ini, cfg_parse_option, cfg_parse_option_secure,
};
use crate_types::String;
use crate_types::json::JsonWrite;
use crate_types::string_list::StringList;

/// The environment variable prefix pgBackRest reads (`PGBACKREST_ENV`, parse.h:19).
const PGBACKREST_ENV: &[u8] = b"PGBACKREST_";

/// Render one option value into the object at the current JSON key.
///
/// Mirrors `checkReportConfigVal()`: a known option contributes a `val` member (an array for a
/// multi-value option, split on `:` for the environment); a secure option is redacted to
/// `<name>`. An option that could not be parsed, or that carries a `no-`/`reset-` prefix that is
/// not valid for it, adds a `warn` member.
fn check_report_config_val(
    json: &mut JsonWrite,
    option_name: &String,
    value_list: &StringList,
    env: bool,
) {
    json.object_begin();

    let option = cfg_parse_option(option_name, CfgParseOptionParam::default());

    if option.found {
        json.key_z(b"val");

        if option.multi {
            assert!(value_list.size() >= 1, "multi option must have a value");
            assert!(
                !cfg_parse_option_secure(option.id),
                "secure option must not be multi"
            );

            // Environment values are split on ':' into a list (checkReportConfigVal()).
            let split;
            let values = if env {
                assert_eq!(
                    value_list.size(),
                    1,
                    "env option must have exactly one value"
                );
                split = StringList::from_split(value_list.get(0), b":");
                &split
            } else {
                value_list
            };

            json.array_begin();
            for value_idx in 0..values.size() {
                json.write_str(Some(values.get(value_idx)));
            }
            json.array_end();
        } else {
            assert_eq!(
                value_list.size(),
                1,
                "single option must have exactly one value"
            );

            if cfg_parse_option_secure(option.id) {
                json.write_str(Some(&String::from_std_str(&format!(
                    "<{}>",
                    option_name.log_text()
                ))));
            } else {
                json.write_str(Some(value_list.get(0)));
            }
        }
    }

    if !option.found || option.negate || option.reset {
        json.key_z(b"warn");

        if !option.found {
            json.write_z(Some(b"invalid option"));
        } else if option.negate {
            json.write_z(Some(b"invalid negate option"));
        } else {
            assert!(option.reset, "expected reset option");
            json.write_z(Some(b"invalid reset option"));
        }
    }

    json.object_end();
}

/// Render the `PGBACKREST_*` environment under the `env` key.
///
/// Mirrors `checkReportConfigEnv()`. The key is the raw environment variable name; the option
/// name the value is parsed against is the name below the prefix, lower-cased, with `_` mapped to
/// `-`. Keys are rendered in ascending order.
fn check_report_config_env(json: &mut JsonWrite, env_vars: &[(String, String)]) {
    json.key_z(b"env");
    json.object_begin();

    let mut matched: Vec<&(String, String)> = env_vars
        .iter()
        .filter(|(key, _)| key.bytes().starts_with(PGBACKREST_ENV))
        .collect();
    matched.sort_by(|left, right| left.0.bytes().cmp(right.0.bytes()));

    for (key, value) in matched {
        let mut option_name = String::from_bytes(&key.bytes()[PGBACKREST_ENV.len()..]);
        option_name.lower();
        option_name.replace_chr(b'_', b'-');

        let mut value_list = StringList::new();
        value_list.add(value);

        json.key(key);
        check_report_config_val(json, &option_name, &value_list, true);
    }

    json.object_end();
}

/// Render the parsed config file under the `file` key, or `null` when no config file was loaded.
///
/// Mirrors `checkReportConfigFile()`. Sections and keys are rendered in ascending order.
fn check_report_config_file(json: &mut JsonWrite, ini: Option<&Ini>) {
    json.key_z(b"file");

    let Some(ini) = ini else {
        json.write_null();
        return;
    };

    let mut section_list = ini_section_list(ini);
    section_list.sort_by(|left, right| left.bytes().cmp(right.bytes()));

    json.object_begin();

    for section in &section_list {
        json.key(section);
        json.object_begin();

        let mut key_list = ini_section_key_list(ini, section);
        key_list.sort_by(|left, right| left.bytes().cmp(right.bytes()));

        for key in &key_list {
            let mut value_list = StringList::new();

            if ini_section_key_is_list(ini, section, key) {
                for value in ini_get_list(ini, section, key).expect("list key must have values") {
                    value_list.add(value);
                }
            } else {
                value_list.add(ini_get(ini, section, key).expect("key must have a value"));
            }

            json.key(key);
            check_report_config_val(json, key, &value_list, false);
        }

        json.object_end();
    }

    json.object_end();
}

/// Render the whole `cfg` object: the environment followed by the config file.
fn check_report_config(json: &mut JsonWrite, env_vars: &[(String, String)], ini: Option<&Ini>) {
    json.key_z(b"cfg");
    json.object_begin();

    check_report_config_env(json, env_vars);
    check_report_config_file(json, ini);

    json.object_end();
}

/// Render the `check --report` document, mirroring `checkReport()` (report.c:236-259).
///
/// Reads the process environment and the already parsed config file through the same global
/// interfaces the command uses, so the output matches whatever configuration was loaded.
#[must_use]
pub fn check_report() -> String {
    use std::os::unix::ffi::OsStrExt;

    let env_vars: Vec<(String, String)> = std::env::vars_os()
        .map(|(key, value)| {
            (
                String::from_bytes(key.as_os_str().as_bytes()),
                String::from_bytes(value.as_os_str().as_bytes()),
            )
        })
        .collect();

    let mut json = JsonWrite::new();
    json.object_begin();
    check_report_config(&mut json, &env_vars, cfg_parse_ini());
    json.object_end();

    json.result().clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate_config::ini::ini_parse;
    use crate_types::json::JsonWrite;

    const TEST_PATH: &str = "/tmp/pgbr-check-test";

    /// Wrap one of the `cfg` renderers in the outer object the command writes.
    fn render(render_fn: impl FnOnce(&mut JsonWrite)) -> std::string::String {
        let mut json = JsonWrite::new();
        json.object_begin();
        render_fn(&mut json);
        json.object_end();
        json.result().log_text()
    }

    fn env_pair(key: &str, value: &str) -> (String, String) {
        (String::from_std_str(key), String::from_std_str(value))
    }

    #[test]
    fn report_no_env_no_config() {
        let env: Vec<(String, String)> = Vec::new();
        let result = render(|json| check_report_config(json, &env, None));
        assert_eq!(result, "{\"cfg\":{\"env\":{},\"file\":null}}");
    }

    /// Every case of `checkStanzaInfo()`'s report rendering, byte for byte, from checkTest.c.
    #[test]
    fn report_env_and_config() {
        let env = vec![
            env_pair("PGBACKREST_BOGUS", "bogus"),
            env_pair("PGBACKREST_BUFFER_SIZE", "64KiB"),
            env_pair("PGBACKREST_DB_INCLUDE", "db1:db2"),
            env_pair("PGBACKREST_NO_ONLINE", "bogus"),
            env_pair("PGBACKREST_RESET_COMPRESS_TYPE", "bogus"),
        ];

        let config = format!(
            "[global]\n\
             repo1-path={TEST_PATH}/repo1\n\
             repo1-cipher-type=aes-256-cbc\n\
             repo1-cipher-pass=ULmO7pKuimOzPEqHH9HUqQln\n\
             repo1-block=y\n\
             no-repo1-block=bogus\n\
             bogus=y\n\
             \n\
             [global:backup]\n\
             start-fast=y\n\
             reset-start-fast=bogus\n\
             \n\
             [test2]\n\
             pg1-path={TEST_PATH}/test2-pg1\n\
             recovery-option=key1=value1\n\
             recovery-option=key2=value2\n\
             \n\
             [test1]\n\
             pg1-path={TEST_PATH}/test1-pg1\n"
        );
        let ini = ini_parse(config.as_bytes(), false).expect("parse config");

        let result = render(|json| check_report_config(json, &env, Some(&ini)));

        let expected = format!(
            concat!(
                "{{\"cfg\":{{\"env\":{{",
                "\"PGBACKREST_BOGUS\":{{\"warn\":\"invalid option\"}},",
                "\"PGBACKREST_BUFFER_SIZE\":{{\"val\":\"64KiB\"}},",
                "\"PGBACKREST_DB_INCLUDE\":{{\"val\":[\"db1\",\"db2\"]}},",
                "\"PGBACKREST_NO_ONLINE\":{{\"val\":\"bogus\",\"warn\":\"invalid negate option\"}},",
                "\"PGBACKREST_RESET_COMPRESS_TYPE\":{{\"val\":\"bogus\",\"warn\":\"invalid reset option\"}}",
                "}},\"file\":{{",
                "\"global\":{{",
                "\"bogus\":{{\"warn\":\"invalid option\"}},",
                "\"no-repo1-block\":{{\"val\":\"bogus\",\"warn\":\"invalid negate option\"}},",
                "\"repo1-block\":{{\"val\":\"y\"}},",
                "\"repo1-cipher-pass\":{{\"val\":\"<repo1-cipher-pass>\"}},",
                "\"repo1-cipher-type\":{{\"val\":\"aes-256-cbc\"}},",
                "\"repo1-path\":{{\"val\":\"{}/repo1\"}}",
                "}},",
                "\"global:backup\":{{",
                "\"reset-start-fast\":{{\"val\":\"bogus\",\"warn\":\"invalid reset option\"}},",
                "\"start-fast\":{{\"val\":\"y\"}}",
                "}},",
                "\"test1\":{{\"pg1-path\":{{\"val\":\"{}/test1-pg1\"}}}},",
                "\"test2\":{{",
                "\"pg1-path\":{{\"val\":\"{}/test2-pg1\"}},",
                "\"recovery-option\":{{\"val\":[\"key1=value1\",\"key2=value2\"]}}",
                "}}",
                "}}}}}}",
            ),
            TEST_PATH, TEST_PATH, TEST_PATH
        );

        assert_eq!(result, expected);
    }

    /// A secure single value is redacted; a multi value renders as an array without splitting for
    /// a config file (only the environment splits on ':').
    #[test]
    fn report_config_val_shapes() {
        let mut json = JsonWrite::new();
        json.object_begin();

        json.key_z(b"multi");
        let mut list = StringList::new();
        list.add(&String::from_std_str("a:b"));
        list.add(&String::from_std_str("c"));
        check_report_config_val(
            &mut json,
            &String::from_std_str("recovery-option"),
            &list,
            false,
        );

        json.key_z(b"secure");
        let mut list = StringList::new();
        list.add(&String::from_std_str("secret"));
        check_report_config_val(
            &mut json,
            &String::from_std_str("repo1-cipher-pass"),
            &list,
            false,
        );

        json.object_end();

        assert_eq!(
            json.result().log_text(),
            "{\"multi\":{\"val\":[\"a:b\",\"c\"]},\"secure\":{\"val\":\"<repo1-cipher-pass>\"}}"
        );
    }
}
