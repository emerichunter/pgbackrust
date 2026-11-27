#!/usr/bin/env python3
"""
gen_config_options.py — Reads the vendored pgBackRest config.yaml and generates
crates/crate-config/src/options.rs with OptionDef / CommandDef structs and static tables.

No dependencies beyond the standard library + PyYAML (import yaml).
"""

import os
import sys

import yaml


# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(SCRIPT_DIR)

VENDORED_YAML = os.path.join(ROOT, "crates", "crate-config", "spec", "config.yaml")
OUTPUT_RS = os.path.join(ROOT, "crates", "crate-config", "src", "options.rs")


# ---------------------------------------------------------------------------
# Helpers — literal emission
# ---------------------------------------------------------------------------

def bool_lit(val: bool) -> str:
    return "true" if val else "false"


def opt_bool_lit(val) -> str:
    if val is None:
        return "None"
    return f"Some({bool_lit(val)})"


def _escape_rust_str(s: str) -> str:
    out = []
    for ch in s:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        else:
            out.append(ch)
    return "".join(out)


def opt_str_lit(val) -> str:
    if val is None:
        return "None"
    return f'Some("{_escape_rust_str(val)}")'


def str_slice_lit(strings) -> str:
    if not strings:
        return "&[]"
    inner = ", ".join(f'"{_escape_rust_str(s)}"' for s in strings)
    return f"&[{inner}]"


# ---------------------------------------------------------------------------
# Read the YAML and extract the upstream commit
# ---------------------------------------------------------------------------

def load_yaml(path: str):
    with open(path, "r", encoding="utf-8") as fh:
        raw = fh.read()
    return yaml.safe_load(raw)


def extract_upstream_commit(path: str) -> str:
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("# Upstream commit:"):
                return line.split(":", 1)[1].strip()
    return "UNKNOWN"


# ---------------------------------------------------------------------------
# Serialization of YAML values into Rust string representations
# ---------------------------------------------------------------------------

def serialize_default(raw) -> str:
    """Default value: string -> use directly; list -> per-type map; None/null -> None."""
    if raw is None:
        return "None"
    if isinstance(raw, str):
        return opt_str_lit(raw)
    if isinstance(raw, list):
        parts = []
        for item in raw:
            if isinstance(item, dict):
                for k, v in item.items():
                    parts.append(f"{k}: {_serialize_scalar_value(v)}")
            else:
                parts.append(str(item))
        return f"Some(\"{{{', '.join(parts)}}}\")"
    if isinstance(raw, bool):
        return opt_str_lit("true" if raw else "false")
    if isinstance(raw, (int, float)):
        return opt_str_lit(str(raw))
    return "None"


def _serialize_scalar_value(val) -> str:
    """Convert a Python scalar to its Rust string representation."""
    if isinstance(val, str):
        return val
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float)):
        return str(val)
    return str(val)


def serialize_allow_range(raw) -> str:
    """allow-range: list of scalars -> [a, b]; list of dicts -> k: [a, b], ..."""
    if raw is None or not isinstance(raw, list):
        return "None"

    if len(raw) == 0:
        return "None"

    # Check if items are dicts (per-type ranges)
    if isinstance(raw[0], dict):
        parts = []
        for item in raw:
            for k, v in item.items():
                if isinstance(v, list):
                    items_str = ", ".join(_serialize_scalar_value(x) for x in v)
                    parts.append(f"{k}: [{items_str}]")
                else:
                    parts.append(f"{k}: {_serialize_scalar_value(v)}")
        return opt_str_lit(", ".join(parts))

    # List of scalars
    items_str = ", ".join(_serialize_scalar_value(x) for x in raw)
    return opt_str_lit(f"[{items_str}]")


def serialize_allow_list(raw) -> str:
    """allow-list: list of scalars and optional dicts."""
    if raw is None or not isinstance(raw, list):
        return "None"

    if len(raw) == 0:
        return "None"

    parts = []
    for item in raw:
        if isinstance(item, dict):
            for k, v in item.items():
                parts.append(f"{k}: {_serialize_scalar_value(v)}")
        else:
            parts.append(_serialize_scalar_value(item))
    return opt_str_lit(f"[{', '.join(parts)}]")


def serialize_depend(raw) -> str:
    """depend: string -> use directly; dict -> option: ..., list: [...], default: ..."""
    if raw is None:
        return "None"
    if isinstance(raw, str):
        return opt_str_lit(raw)
    if isinstance(raw, dict):
        parts = []
        if "option" in raw:
            parts.append(f"option: {raw['option']}")
        if "list" in raw:
            lst = raw["list"]
            if isinstance(lst, list):
                items = ", ".join(_serialize_scalar_value(x) for x in lst)
                parts.append(f"list: [{items}]")
            else:
                parts.append(f"list: {_serialize_scalar_value(lst)}")
        if "default" in raw:
            parts.append(f"default: {_serialize_scalar_value(raw['default'])}")
        if not parts:
            return "None"
        return opt_str_lit(", ".join(parts))
    return "None"


def serialize_command(raw) -> str:
    """command: string -> ref: xxx; dict -> comma-separated entries."""
    if raw is None:
        return "None"
    if isinstance(raw, str):
        return opt_str_lit(f"ref: {raw}")
    if isinstance(raw, dict):
        parts = []
        for key, val in raw.items():
            if key.startswith("+") or key.startswith("-"):
                # Shortcut keys like +role, +inherit, -command
                if isinstance(val, str):
                    parts.append(f"{key}: {val}")
                elif isinstance(val, dict):
                    inner = _serialize_dict_inline(val)
                    if inner:
                        parts.append(f"{key}: {{{inner}}}")
                    else:
                        parts.append(f"{key}: {{}}")
                else:
                    parts.append(f"{key}: {_serialize_scalar_value(val)}")
            else:
                # Regular command key
                if isinstance(val, dict):
                    inner = _serialize_dict_inline(val)
                    if inner:
                        parts.append(f"{key}: {{{inner}}}")
                    else:
                        parts.append(f"{key}: {{}}")
                elif isinstance(val, str):
                    parts.append(f"{key}: {val}")
                else:
                    parts.append(f"{key}: {_serialize_scalar_value(val)}")
        if not parts:
            return "None"
        return opt_str_lit(", ".join(parts))
    return "None"


def _serialize_dict_inline(d: dict) -> str:
    """Serialize a dict's key-value pairs for inline use."""
    parts = []
    for k, v in d.items():
        if isinstance(v, dict):
            inner = _serialize_dict_inline(v)
            if inner:
                parts.append(f"{k}: {{{inner}}}")
            else:
                parts.append(f"{k}: {{}}")
        elif isinstance(v, list):
            items = ", ".join(_serialize_scalar_value(x) for x in v)
            parts.append(f"{k}: [{items}]")
        elif isinstance(v, bool):
            parts.append(f"{k}: {bool_lit(v)}")
        elif isinstance(v, str):
            parts.append(f"{k}: {v}")
        else:
            parts.append(f"{k}: {_serialize_scalar_value(v)}")
    return ", ".join(parts)


# ---------------------------------------------------------------------------
# Option extraction
# ---------------------------------------------------------------------------

def extract_deprecate_keys(opt_name: str, raw: dict) -> list:
    """Extract deprecation alias keys, excluding self-references."""
    dep = raw.get("deprecate")
    if not isinstance(dep, dict):
        return []
    return sorted(k for k in dep.keys() if k != opt_name)


def is_option_boolean(raw: dict) -> bool:
    return raw.get("type", "") == "boolean"


def extract_option(opt_name: str, raw: dict) -> dict:
    """Return a dict with all OptionDef field values ready for serialization."""
    return {
        "name": opt_name,
        "opt_type": raw.get("type", ""),
        "default_val": raw.get("default"),
        "scope": None,
        "group": raw.get("group"),
        "section": raw.get("section"),
        "negate": raw.get("negate", is_option_boolean(raw)),
        "required": raw.get("required"),
        "internal": raw.get("internal", False),
        "secure": raw.get("secure", False),
        "beta": raw.get("beta", False),
        "deprecate": extract_deprecate_keys(opt_name, raw),
        "allow_range": raw.get("allow-range"),
        "allow_list": raw.get("allow-list"),
        "depend": raw.get("depend"),
        "sequence": raw.get("sequence", False),
        "command": raw.get("command"),
    }


def emit_option_def(opt: dict) -> str:
    """Format a single OptionDef block."""
    return (
        "    OptionDef {\n"
        f'        name: "{opt["name"]}",\n'
        f'        opt_type: "{opt["opt_type"]}",\n'
        f"        default: {serialize_default(opt['default_val'])},\n"
        f"        scope: {opt_str_lit(opt['scope'])},\n"
        f"        group: {opt_str_lit(opt['group'])},\n"
        f"        section: {opt_str_lit(opt['section'])},\n"
        f"        negate: {bool_lit(opt['negate'])},\n"
        f"        required: {opt_bool_lit(opt['required'])},\n"
        f"        internal: {bool_lit(opt['internal'])},\n"
        f"        secure: {bool_lit(opt['secure'])},\n"
        f"        beta: {bool_lit(opt['beta'])},\n"
        f"        deprecate: {str_slice_lit(opt['deprecate'])},\n"
        f"        allow_range: {serialize_allow_range(opt['allow_range'])},\n"
        f"        allow_list: {serialize_allow_list(opt['allow_list'])},\n"
        f"        depend: {serialize_depend(opt['depend'])},\n"
        f"        sequence: {bool_lit(opt['sequence'])},\n"
        f"        command: {serialize_command(opt['command'])},\n"
        "    },"
    )


# ---------------------------------------------------------------------------
# Command extraction
# ---------------------------------------------------------------------------

def extract_command(cmd_name: str, raw: dict) -> dict:
    """Return a dict with all CommandDef field values."""
    command_role_raw = raw.get("command-role", {})
    roles = sorted(command_role_raw.keys()) if isinstance(command_role_raw, dict) else []

    return {
        "name": cmd_name,
        "lock_required": raw.get("lock-required", False),
        "lock_remote_required": raw.get("lock-remote-required", False),
        "lock_type": raw.get("lock-type"),
        "log_file": raw.get("log-file", True),
        "log_level_default": raw.get("log-level-default"),
        "internal": raw.get("internal", False),
        "parameter_allowed": raw.get("parameter-allowed", False),
        "command_role": roles,
    }


def emit_command_def(cmd: dict) -> str:
    """Format a single CommandDef block."""
    return (
        "    CommandDef {\n"
        f'        name: "{cmd["name"]}",\n'
        f"        lock_required: {bool_lit(cmd['lock_required'])},\n"
        f"        lock_remote_required: {bool_lit(cmd['lock_remote_required'])},\n"
        f"        lock_type: {opt_str_lit(cmd['lock_type'])},\n"
        f"        log_file: {bool_lit(cmd['log_file'])},\n"
        f"        log_level_default: {opt_str_lit(cmd['log_level_default'])},\n"
        f"        internal: {bool_lit(cmd['internal'])},\n"
        f"        parameter_allowed: {bool_lit(cmd['parameter_allowed'])},\n"
        f"        command_role: {str_slice_lit(cmd['command_role'])},\n"
        "    },"
    )


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def generate():
    commit = extract_upstream_commit(VENDORED_YAML)
    data = load_yaml(VENDORED_YAML)

    commands_raw = data.get("command", {})
    options_raw = data.get("option", {})

    # Extract commands
    commands = []
    for cmd_name in sorted(commands_raw.keys()):
        commands.append(extract_command(cmd_name, commands_raw[cmd_name] or {}))

    # Extract options
    options = []
    for opt_name in sorted(options_raw.keys()):
        raw = options_raw[opt_name]
        if raw is None:
            raw = {}
        options.append(extract_option(opt_name, raw))

    # Build the output
    lines = []

    # Header
    lines.append("// Automatically generated by scripts/gen_config_options.py")
    lines.append("// from crates/crate-config/spec/config.yaml")
    lines.append(f"// (vendored from upstream pgBackRest build/config.yaml at commit {commit}).")
    lines.append("// DO NOT EDIT BY HAND.")
    lines.append("")
    lines.append("#![allow(missing_docs, clippy::too_many_lines)]")
    lines.append("")

    # OptionDef struct
    lines.append("/// Definition of a single configuration option.")
    lines.append("#[derive(Debug)]")
    lines.append("#[allow(missing_docs)]")
    lines.append("pub struct OptionDef {")
    lines.append("    pub name: &'static str,")
    lines.append("    pub opt_type: &'static str,")
    lines.append("    pub default: Option<&'static str>,")
    lines.append("    pub scope: Option<&'static str>,")
    lines.append("    pub group: Option<&'static str>,")
    lines.append("    pub section: Option<&'static str>,")
    lines.append("    pub negate: bool,")
    lines.append("    pub required: Option<bool>,")
    lines.append("    pub internal: bool,")
    lines.append("    pub secure: bool,")
    lines.append("    pub beta: bool,")
    lines.append("    pub deprecate: &'static [&'static str],")
    lines.append("    pub allow_range: Option<&'static str>,")
    lines.append("    pub allow_list: Option<&'static str>,")
    lines.append("    pub depend: Option<&'static str>,")
    lines.append("    pub sequence: bool,")
    lines.append("    pub command: Option<&'static str>,")
    lines.append("}")
    lines.append("")

    # CommandDef struct
    lines.append("/// Definition of a single command.")
    lines.append("#[derive(Debug)]")
    lines.append("#[allow(missing_docs)]")
    lines.append("pub struct CommandDef {")
    lines.append("    pub name: &'static str,")
    lines.append("    pub lock_required: bool,")
    lines.append("    pub lock_remote_required: bool,")
    lines.append("    pub lock_type: Option<&'static str>,")
    lines.append("    pub log_file: bool,")
    lines.append("    pub log_level_default: Option<&'static str>,")
    lines.append("    pub internal: bool,")
    lines.append("    pub parameter_allowed: bool,")
    lines.append("    pub command_role: &'static [&'static str],")
    lines.append("}")
    lines.append("")

    # OPTIONS array
    lines.append(f"/// {len(options)} option definitions, sorted alphabetically by name.")
    lines.append("#[allow(missing_docs)]")
    lines.append("#[rustfmt::skip]")
    lines.append(f"pub static OPTIONS: &[OptionDef] = &[")
    for opt in options:
        lines.append(emit_option_def(opt))
    lines.append("];")
    lines.append("")

    # COMMANDS array
    lines.append(f"/// {len(commands)} command definitions, sorted alphabetically by name.")
    lines.append("#[allow(missing_docs)]")
    lines.append("#[rustfmt::skip]")
    lines.append(f"pub static COMMANDS: &[CommandDef] = &[")
    for cmd in commands:
        lines.append(emit_command_def(cmd))
    lines.append("];")
    lines.append("")

    # Write
    with open(OUTPUT_RS, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")

    print(f"Generated {OUTPUT_RS}")
    print(f"  {len(options)} options, {len(commands)} commands")


if __name__ == "__main__":
    generate()