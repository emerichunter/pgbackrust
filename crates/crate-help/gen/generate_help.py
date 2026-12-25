#!/usr/bin/env python3
"""generate_help.py — build the help data table for crate-help.

This is the Rust port's replacement for upstream's build-time help generation
(`build/lib/help/parse.py` + `build/lib/help/render.py`). It reads:

  * `crates/crate-config/spec/config.yaml` — the option/command declaration the port
    already generates its validation metadata from (so help cannot list an option the
    rest of the program does not know), and
  * `crates/crate-help/spec/reference.xml` — the upstream help declaration (summaries,
    descriptions, sections, dependencies, deprecated names), vendored verbatim.

and writes `crates/crate-help/src/data.rs`: a flat table the renderer (`render.rs`,
a port of `src/command/help/help.c`) consumes.

Why a flat table rather than upstream's packed blob: the renderer needs the same data
upstream reads from its packed help, but we want the option list to come from the
config declaration at runtime (so a new option shows up without a second registration
step). The generator resolves the same things upstream's `_pack()` does — the
command-specific overrides, the dependency text, the deprecated names — and emits them
as ordinary Rust statics.

Regenerate with:

    python3 crates/crate-help/gen/generate_help.py

The vendored `reference.xml` is pinned to the same upstream commit as the config
snapshot (`1d7f3846367e`, the tip that added `restore-sync-method`) so the two never
disagree about which options exist.
"""

from __future__ import annotations

import copy
import os
import re
import sys
import xml.etree.ElementTree as ET

import yaml

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(SCRIPT_DIR)))
CONFIG_YAML = os.path.join(ROOT, "crates", "crate-config", "spec", "config.yaml")
REFERENCE_XML = os.path.join(ROOT, "crates", "crate-help", "spec", "reference.xml")
OUTPUT_RS = os.path.join(ROOT, "crates", "crate-help", "src", "data.rs")

# Upstream command names that take no options of their own (help/version).
CMD_HELP = "help"
CMD_VERSION = "version"

# render.py tag tables.
_TAG_TEXT = {"backrest": "pgBackRest", "postgres": "PostgreSQL"}
_TAG_WRAP = {
    "admonition": ("NOTE: ", "\n\n"),
    "list": ("", "\n"),
    "list-item": ("* ", "\n"),
    "p": ("", "\n\n"),
    "quote": ('"', '"'),
}
_TAG_CONTENT = (
    "b",
    "br-option",
    "cmd",
    "code",
    "exe",
    "file",
    "host",
    "i",
    "id",
    "link",
    "path",
    "pg-setting",
    "proper",
    "setting",
)


def die(message: str) -> None:
    sys.stderr.write(f"generate_help: {message}\n")
    sys.exit(1)


# ---------------------------------------------------------------------------
# render.py — console text rendering
# ---------------------------------------------------------------------------


def render_text(text):
    """Render a run of text. Layout-only whitespace is dropped."""
    if text is None:
        return ""

    if "\n" in text:
        if text.strip() != "":
            die("text %r is invalid" % text)
        return ""

    return text.replace("{[dash]}", "-")


def render_node(node):
    """Render the content of a node as console text."""
    result = render_text(node.text)

    for child in node:
        if child.tag in _TAG_TEXT:
            result += _TAG_TEXT[child.tag]
        elif child.tag in _TAG_WRAP:
            begin, end = _TAG_WRAP[child.tag]
            result += begin + render_node(child) + end
        elif child.tag in _TAG_CONTENT:
            result += render_node(child)
        else:
            die("unknown tag '%s'" % child.tag)

        result += render_text(child.tail)

    return result


def render_xml(node):
    """Render a help node as the console text the help shows."""
    return render_node(node).strip()


def _opt(name):
    return _OPT_BY_NAME[name]


def render_depend(depend):
    """Render what an option is valid with, e.g. repo-type in (azure, s3), or None."""
    if depend is None:
        return None

    # A scalar depend inherits the named option's dependency.
    seen = set()
    while depend.inherit is not None:
        if depend.inherit in seen:
            die("circular depend inherit for '%s'" % depend.inherit)
        seen.add(depend.inherit)
        depend = _opt(depend.inherit).depend
        if depend is None:
            return None

    # Follow a dependency on an option being set to the dependency of that option when that
    # option has a default and its dependency does not.
    while (
        depend.value_list is None
        and _opt(depend.option).depend is not None
        and _opt(depend.option).depend.default_value is None
        and _opt(depend.option).default_value is not None
        and _opt(depend.option).default_value.value is not None
    ):
        depend = _opt(depend.option).depend

    if depend.value_list is None:
        return depend.option

    value_list = [
        ("y" if value == "true" else "n") if _opt(depend.option).type == "boolean" else value
        for value in depend.value_list
    ]

    if len(value_list) == 1:
        return "%s=%s" % (depend.option, value_list[0])

    return "%s in (%s)" % (depend.option, ", ".join(value_list))


# ---------------------------------------------------------------------------
# config.yaml — just enough resolution for the help declaration
# ---------------------------------------------------------------------------


class Depend:
    def __init__(self, option, default_value, value_list, inherit=None):
        self.option = option
        self.default_value = default_value
        self.value_list = value_list
        self.inherit = inherit


class Default:
    def __init__(self, value=None, map_list=None):
        self.value = value
        self.map_list = map_list


class ConfigOpt:
    def __init__(self, name):
        self.name = name
        self.type = None
        self.section = None
        self.internal = False
        self.default_value = None
        self.allow_list = None
        self.depend = None
        self.deprecate = None
        self.format = None
        self.command = None  # raw command mapping or scalar


def _find(items, name):
    for item in items:
        if item.name == name:
            return item
    return None


def _raw_depend(raw):
    """Build a Depend from a raw YAML mapping (option/list/default) or a scalar inherit."""
    if raw is None:
        return None

    # A scalar names the option whose dependency this one takes.
    if isinstance(raw, str):
        return Depend(None, None, None, inherit=raw)

    option_name = raw.get("option")

    default_value = None
    if "default" in raw:
        default_value = Default(value=_scalar(raw["default"]))

    value_list = None
    if "list" in raw:
        value_list = [_scalar(v) for v in raw["list"]]

    return Depend(option_name, default_value, value_list)


def _scalar(value):
    """A YAML scalar rendered the way the C build renders it (booleans as true/false)."""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


# PyYAML's default resolver follows YAML 1.1, where `off`, `on`, `yes`, `no`, `y` and `n` are
# booleans. Upstream's config loader does not do that (they are ordinary strings, e.g. the log
# levels), so restrict booleans to true/false as the C build does.
class ConfigLoader(yaml.SafeLoader):
    pass


for _ch, _resolvers in list(ConfigLoader.yaml_implicit_resolvers.items()):
    ConfigLoader.yaml_implicit_resolvers[_ch] = [
        (tag, regexp)
        for tag, regexp in _resolvers
        if tag != "tag:yaml.org,2002:bool"
    ]
ConfigLoader.add_implicit_resolver(
    "tag:yaml.org,2002:bool", re.compile(r"^(?:true|false)$", re.I), list("tf")
)


def _norm_allow_list(raw):
    """Normalise an allow list: a value may be a map of the value to the feature it compiles with."""
    if raw is None:
        return None
    result = []
    for value in raw:
        if isinstance(value, dict):
            for key in value:
                result.append(str(key))
        else:
            result.append(str(value))
    return result


def _load_yaml(path):
    with open(path, "r", encoding="utf-8") as fh:
        return yaml.load(fh, Loader=ConfigLoader)


def load_config():
    global _OPT_BY_NAME
    cfg = _load_yaml(CONFIG_YAML)

    raw_options = cfg["option"]

    # Resolve `inherit` first: an option that inherits takes every unset field from the
    # option it names (build/lib/config/parse.py:555-575).
    opt_by_name = {}

    def resolve(name, seen=None):
        if name in opt_by_name:
            return opt_by_name[name]

        seen = seen or set()
        if name in seen:
            die("circular inherit for option '%s'" % name)
        seen.add(name)

        raw = raw_options[name]
        opt = ConfigOpt(name)

        parent = None
        if "inherit" in raw:
            parent = resolve(raw["inherit"], seen)

        # Start from the parent's resolved values, then override.
        if parent is not None:
            opt.type = parent.type
            opt.section = parent.section
            opt.internal = parent.internal
            opt.default_value = parent.default_value
            opt.allow_list = parent.allow_list
            opt.depend = parent.depend
            opt.format = parent.format
            opt.command = parent.command
            opt.deprecate = None  # deprecations are not inherited

        if "type" in raw:
            opt.type = raw["type"]
        if "section" in raw:
            opt.section = raw["section"]
        if "internal" in raw:
            opt.internal = bool(raw["internal"])
        if "default" in raw:
            opt.default_value = _default(raw["default"])
        if "allow-list" in raw:
            opt.allow_list = _norm_allow_list(raw["allow-list"])
        if "depend" in raw:
            opt.depend = _raw_depend(raw["depend"])
        if "format" in raw:
            opt.format = int(raw["format"])
        if "command" in raw:
            opt.command = raw["command"]
        if "deprecate" in raw:
            opt.deprecate = parse_deprecate(raw["deprecate"])

        if opt.type is None:
            die("option '%s' requires 'type'" % name)

        opt_by_name[name] = opt
        return opt

    for name in raw_options:
        resolve(name)

    _OPT_BY_NAME = opt_by_name

    # A scalar depend inherits the named option's dependency; resolve it now that every option
    # exists (build/lib/config/parse.py:355-365).
    def resolve_depend(depend, seen=None):
        if depend is None or depend.inherit is None:
            return depend
        seen = seen or set()
        if depend.inherit in seen:
            die("circular depend inherit for '%s'" % depend.inherit)
        seen.add(depend.inherit)
        return resolve_depend(_opt(depend.inherit).depend, seen)

    for name in raw_options:
        opt_by_name[name].depend = resolve_depend(opt_by_name[name].depend)

    commands = list(cfg["command"].keys())
    return opt_by_name, commands


def _default(raw):
    if isinstance(raw, list):
        return Default(map_list=raw)
    return Default(value=_scalar(raw))


def command_overrides(opt, seen=None):
    """Per-command overrides declared in the option's `command` mapping.

    Returns {command: {internal, depend}} for the keys the help renderer cares about. A scalar
    command names another option to take the command list (and its overrides) from
    (`_option_command_list()` in `build/lib/config/parse.py`), so it is followed."""
    if isinstance(opt.command, str):
        seen = seen or set()
        if opt.command in seen:
            return {}
        seen.add(opt.command)
        return command_overrides(_opt(opt.command), seen)

    result = {}
    if isinstance(opt.command, dict):
        for cmd, detail in opt.command.items():
            if not isinstance(detail, dict):
                continue
            entry = {}
            if "internal" in detail:
                entry["internal"] = bool(detail["internal"])
            if "depend" in detail:
                entry["depend"] = detail["depend"]
            if entry:
                result[cmd] = entry
    return result


def parse_deprecate(raw):
    """Deprecated names with the `?` index marker stripped and duplicates merged, sorted by name.

    Port of `_deprecate_list()` (`build/lib/config/parse.py:403-429`)."""
    names = {}
    for name in (raw or {}):
        names[name.replace("?", "", 1)] = True
    return sorted(names)


# ---------------------------------------------------------------------------
# help declaration (reference.xml)
# ---------------------------------------------------------------------------


class HlpCommand:
    def __init__(self, name, title, summary, description, opt_list):
        self.name = name
        self.title = title
        self.summary = summary
        self.description = description
        self.opt_list = opt_list


class HlpOption:
    def __init__(self, name, section, title, summary, description, example_list):
        self.name = name
        self.section = section
        self.title = title
        self.summary = summary
        self.description = description
        self.description_command = None
        self.example_list = example_list
        self.command = None


def _node_text(node):
    if node is None:
        return None
    return node.text


def _find_hlp(items, name):
    for item in items or []:
        if item.name == name:
            return item
    return None


def _option_list(xml_opts, opt_list, section_default, command):
    for xml_opt in xml_opts:
        example_list = [e.text for e in xml_opt.findall("example")]
        command_from = xml_opt.get("command") if command else None

        opt_hlp = HlpOption(
            xml_opt.get("id"),
            xml_opt.get("section") or section_default,
            xml_opt.get("name"),
            _child(xml_opt, "summary"),
            _child(xml_opt, "text"),
            example_list if example_list else None,
        )
        opt_hlp.command = command_from
        opt_list.append(opt_hlp)

    opt_list.sort(key=lambda o: o.name)


def _child(node, tag):
    found = node.find(tag)
    if found is None:
        return None
    return found


def help_option_list(xml):
    result = []

    for section in xml.findall("config/config-section-list/config-section"):
        _option_list(
            section.findall("config-key-list/config-key"),
            result,
            section.get("id"),
            False,
        )

    general = xml.find("operation/operation-general/option-list")
    if general is not None:
        _option_list(general.findall("option"), result, None, False)

    return result


def help_command_list(xml):
    result = []

    for xml_cmd in xml.findall("operation/command-list/command"):
        opt_list = None
        xml_opt_list = xml_cmd.find("option-list")
        if xml_opt_list is not None:
            opt_list = []
            _option_list(xml_opt_list.findall("option"), opt_list, None, True)

        result.append(
            HlpCommand(
                xml_cmd.get("id"),
                xml_cmd.get("name"),
                _child(xml_cmd, "summary"),
                _child(xml_cmd, "text"),
                opt_list,
            )
        )

    result.sort(key=lambda c: c.name)
    return result


# ---------------------------------------------------------------------------
# allow-list rendering (parse.py:_allow_list*)
# ---------------------------------------------------------------------------


def _allow_list_find(node):
    result = []
    for child in node:
        if child.tag == "allow-list":
            result.append((node, child))
        else:
            result.extend(_allow_list_find(child))
    return result


def _allow_list_inherit(xml_allow, inherit_map, name):
    inherit = xml_allow.get("inherit")
    if inherit is None:
        return xml_allow

    inherit_cmd = xml_allow.get("command")
    key = (inherit_cmd, inherit)
    if key not in inherit_map:
        die("%s inherits the allow list of option '%s', which does not describe one" % (name, inherit))
    return inherit_map[key]


def _allow_list_inherit_add(inherit_map, key, description):
    for _, xml_allow in _allow_list_find(description):
        if xml_allow.findall("allow-item"):
            inherit_map[key] = xml_allow


def _content_add(node, text):
    """Append text to a node's content, after any children (upstream xml_node_content_add)."""
    if len(node):
        node[-1].tail = (node[-1].tail or "") + text
    else:
        node.text = (node.text or "") + text


def _child_add(node, source):
    """Copy everything a source node holds into another node (upstream xml_node_child_add)."""
    _content_add(node, source.text or "")

    for child in source:
        added = ET.SubElement(node, child.tag)
        for name, value in child.attrib.items():
            added.set(name, value)
        _child_add(added, child)
        _content_add(node, child.tail or "")


def _child_replace(parent, node, source):
    """Replace a node with a copy of everything a source node holds (upstream xml_node_child_replace)."""
    index = list(parent).index(node)

    replace = ET.Element(node.tag)
    _child_add(replace, source)

    tail = node.tail or ""
    parent.remove(node)

    for offset, child in enumerate(list(replace)):
        parent.insert(index + offset, child)

    if index == 0:
        parent.text = (parent.text or "") + (replace.text or "")
    else:
        parent[index - 1].tail = (parent[index - 1].tail or "") + (replace.text or "")

    if len(replace) > 0:
        parent[index + len(replace) - 1].tail = (parent[index + len(replace) - 1].tail or "") + tail
    elif index == 0:
        parent.text = (parent.text or "") + tail
    else:
        parent[index - 1].tail = (parent[index - 1].tail or "") + tail


def _allow_list_item_render(xml_allow):
    """The p/list the reader sees for an allow-list that describes each value."""
    text = ET.Element("text")
    p = ET.SubElement(text, "p")
    _content_add(p, "The following %s are supported:" % xml_allow.get("caption"))
    lst = ET.SubElement(text, "list")
    for item in xml_allow.findall("allow-item"):
        li = ET.SubElement(lst, "list-item")
        idel = ET.SubElement(li, "id")
        _content_add(idel, item.get("id"))
        _content_add(li, " - ")
        _child_add(li, item)
    return text


def _allow_list_value_render(value_list):
    """Render an allow-list that describes no value as the values alone."""
    text = ET.Element("text")
    for index, value in enumerate(value_list):
        if index > 0:
            if index < len(value_list) - 1:
                _content_add(text, ", ")
            else:
                _content_add(text, ", and " if len(value_list) > 2 else " and ")
        idel = ET.SubElement(text, "id")
        _content_add(idel, str(value))
    return text


def _allow_list_render(xml_text, allow_list, name, inherit_map):
    xml_allow_list = _allow_list_find(xml_text)

    if allow_list is not None and not xml_allow_list:
        die("%s must document its allow list" % name)

    for parent, xml_node in xml_allow_list:
        if allow_list is None:
            die("%s does not have an allow list" % name)

        xml_allow = _allow_list_inherit(xml_node, inherit_map, name)
        allow_value_list = [str(v) for v in allow_list]
        xml_item_list = xml_allow.findall("allow-item")

        if xml_item_list:
            value_list = [item.get("id") for item in xml_item_list]
            if sorted(value_list) != sorted(allow_value_list):
                die(
                    "%s allow list is documented as '%s' but declared as '%s'"
                    % (name, ", ".join(value_list), ", ".join(allow_value_list))
                )
            replacement = _allow_list_item_render(xml_allow)
        else:
            replacement = _allow_list_value_render(allow_value_list)

        _child_replace(parent, xml_node, replacement)


def apply_allow_lists(hlp, opt_by_name):
    inherit_map = {}

    for opt_hlp in hlp["opt_list"]:
        if opt_hlp.description is not None:
            _allow_list_inherit_add(inherit_map, (None, opt_hlp.name), opt_hlp.description)

    for cmd_hlp in hlp["cmd_list"]:
        for opt_hlp in cmd_hlp.opt_list or []:
            if opt_hlp.description is not None:
                _allow_list_inherit_add(inherit_map, (cmd_hlp.name, opt_hlp.name), opt_hlp.description)

    for name, opt in opt_by_name.items():
        opt_hlp = _find_hlp(hlp["opt_list"], name)
        if opt_hlp is not None and opt_hlp.description is not None:
            _allow_list_render(opt_hlp.description, opt.allow_list, "option '%s'" % name, inherit_map)

        # Every command that documents the option has its own description; the allow list is what
        # the command allows, or the option's list when the command allows the same.
        for cmd_hlp in hlp["cmd_list"]:
            opt_cmd_hlp = _find_hlp(cmd_hlp.opt_list, name)
            if opt_cmd_hlp is None or opt_cmd_hlp.description is None:
                continue
            cmd_allow = _command_allow_list(opt, cmd_hlp.name)
            _allow_list_render(
                opt_cmd_hlp.description,
                cmd_allow if cmd_allow is not None else opt.allow_list,
                "option '%s' for command '%s'" % (name, cmd_hlp.name),
                inherit_map,
            )


def _command_allow_list(opt, cmd_name):
    if isinstance(opt.command, dict):
        detail = opt.command.get(cmd_name)
        if isinstance(detail, dict) and "allow-list" in detail:
            return _norm_allow_list(detail["allow-list"])
    return None


def _option_command_inherit(hlp):
    for cmd_hlp in hlp["cmd_list"]:
        for opt_hlp in cmd_hlp.opt_list or []:
            if opt_hlp.command is None:
                continue

            cmd_hlp_from = _find_hlp(hlp["cmd_list"], opt_hlp.command)
            opt_hlp_from = None if cmd_hlp_from is None else _find_hlp(cmd_hlp_from.opt_list, opt_hlp.name)

            if opt_hlp_from is None or opt_hlp_from.command is not None:
                die(
                    "option '%s' for command '%s' names command '%s', which does not document it"
                    % (opt_hlp.name, cmd_hlp.name, opt_hlp.command)
                )

            opt_hlp.title = opt_hlp_from.title
            opt_hlp.summary = opt_hlp_from.summary
            opt_hlp.description = copy.deepcopy(opt_hlp_from.description)
            opt_hlp.example_list = opt_hlp_from.example_list


def _option_command_resolve(hlp):
    for cmd_hlp in hlp["cmd_list"]:
        for opt_hlp in cmd_hlp.opt_list or []:
            opt_hlp.description_command = opt_hlp.description
            opt_hlp_all = _find_hlp(hlp["opt_list"], opt_hlp.name)

            if opt_hlp_all is None:
                if opt_hlp.title is None or opt_hlp.summary is None:
                    die(
                        "option '%s' for command '%s' must have a name and summary"
                        % (opt_hlp.name, cmd_hlp.name)
                    )
                continue

            if opt_hlp.title is None:
                opt_hlp.title = opt_hlp_all.title
            if opt_hlp.summary is None:
                opt_hlp.summary = opt_hlp_all.summary
            if opt_hlp.example_list is None:
                opt_hlp.example_list = opt_hlp_all.example_list

            if opt_hlp_all.description is not None:
                combined = ET.Element("text")
                _child_add(combined, opt_hlp_all.description)
                _child_add(combined, opt_hlp.description_command)
                opt_hlp.description = combined


def parse_help(xml, opt_by_name):
    hlp = {
        "cmd_list": help_command_list(xml),
        "opt_list": help_option_list(xml),
    }

    _option_command_inherit(hlp)
    apply_allow_lists(hlp, opt_by_name)
    _option_command_resolve(hlp)

    return hlp


# ---------------------------------------------------------------------------
# emit
# ---------------------------------------------------------------------------


def rust_str(value):
    if value is None:
        return "None"
    out = []
    for ch in value:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        else:
            out.append(ch)
    return 'Some("%s")' % "".join(out)


def rust_str_plain(value):
    if value is None:
        return '""'
    return rust_str(value)[5:-1] if value else '""'


def emit(hlp, opt_by_name, command_names, path):
    lines = []
    lines.append("// Automatically generated by gen/generate_help.py from")
    lines.append("// crates/crate-config/spec/config.yaml and crates/crate-help/spec/reference.xml.")
    lines.append("// Do not edit by hand.")
    lines.append("")
    lines.append("/// Help for one command.")
    lines.append("#[derive(Debug)]")
    lines.append("pub struct HelpCommandData {")
    lines.append("    /// Command name, e.g. `backup`.")
    lines.append("    pub name: &'static str,")
    lines.append("    /// Internal command (not listed in the general help).")
    lines.append("    pub internal: bool,")
    lines.append("    /// Short summary line.")
    lines.append("    pub summary: &'static str,")
    lines.append("    /// Full description.")
    lines.append("    pub description: &'static str,")
    lines.append("}")
    lines.append("")
    lines.append("/// What a command declares for an option that differs from the option itself.")
    lines.append("#[derive(Debug)]")
    lines.append("pub struct HelpOptionOverrideData {")
    lines.append("    /// Command the override applies to.")
    lines.append("    pub command: &'static str,")
    lines.append("    /// Resolved internal flag for this command.")
    lines.append("    pub internal: bool,")
    lines.append("    /// Command-specific summary, when the command documents one.")
    lines.append("    pub summary: Option<&'static str>,")
    lines.append("    /// Command-specific description.")
    lines.append("    pub description: Option<&'static str>,")
    lines.append("    /// Dependency text when it differs from the option's.")
    lines.append("    pub depend: Option<&'static str>,")
    lines.append("}")
    lines.append("")
    lines.append("/// Help for one option.")
    lines.append("#[derive(Debug)]")
    lines.append("pub struct HelpOptionData {")
    lines.append("    /// Option name, e.g. `repo-type`.")
    lines.append("    pub name: &'static str,")
    lines.append("    /// Internal option.")
    lines.append("    pub internal: bool,")
    lines.append("    /// Help section, or None when only the commands document it.")
    lines.append("    pub section: Option<&'static str>,")
    lines.append("    /// Short summary line.")
    lines.append("    pub summary: &'static str,")
    lines.append("    /// Full description.")
    lines.append("    pub description: &'static str,")
    lines.append("    /// What the option is valid with.")
    lines.append("    pub depend: Option<&'static str>,")
    lines.append("    /// Minimum repository format, when the option declares one.")
    lines.append("    pub format: Option<u32>,")
    lines.append("    /// Deprecated names.")
    lines.append("    pub deprecated: &'static [&'static str],")
    lines.append("    /// Per-command overrides.")
    lines.append("    pub overrides: &'static [HelpOptionOverrideData],")
    lines.append("}")
    lines.append("")

    # Commands, in the config declaration order (matching ConfigCommand).
    lines.append("/// Command help, indexed by command name.")
    lines.append("#[rustfmt::skip]")
    lines.append("pub static HELP_COMMANDS: &[HelpCommandData] = &[")
    for name in command_names:
        cmd_hlp = _find_hlp(hlp["cmd_list"], name)
        if cmd_hlp is None:
            die("command '%s' must have help" % name)
        lines.append("    HelpCommandData {")
        lines.append('        name: "%s",' % name)
        lines.append("        internal: %s," % ("true" if _command_internal(name, opt_by_name) else "false"))
        lines.append("        summary: %s," % rust_str_plain(render_xml(cmd_hlp.summary)))
        lines.append("        description: %s," % rust_str_plain(render_xml(cmd_hlp.description)))
        lines.append("    },")
    lines.append("];")
    lines.append("")

    # Options, in the config declaration order (matching ConfigOption).
    lines.append("/// Option help, indexed by option name.")
    lines.append("#[rustfmt::skip]")
    lines.append("pub static HELP_OPTIONS: &[HelpOptionData] = &[")
    for name, opt in opt_by_name.items():
        opt_hlp = _find_hlp(hlp["opt_list"], name)
        if opt_hlp is None:
            # An option documented only by commands has no general help of its own.
            section = "None"
            summary = '""'
            description = '""'
        else:
            section = rust_str(opt_hlp.section)
            summary = rust_str_plain(render_xml(opt_hlp.summary)) if opt_hlp.summary is not None else '""'
            description = rust_str_plain(render_xml(opt_hlp.description)) if opt_hlp.description is not None else '""'

        depend = rust_str(render_depend(opt.depend))

        deprecate = [d for d in (opt.deprecate or []) if d != name]
        deprecated = "&[%s]" % ", ".join('"%s"' % d for d in deprecate) if deprecate else "&[]"

        overrides = _overrides(name, opt, opt_by_name, hlp)

        lines.append("    HelpOptionData {")
        lines.append('        name: "%s",' % name)
        lines.append("        internal: %s," % ("true" if opt.internal else "false"))
        lines.append("        section: %s," % section)
        lines.append("        summary: %s," % summary)
        lines.append("        description: %s," % description)
        lines.append("        depend: %s," % depend)
        lines.append("        format: %s," % (("Some(%d)" % opt.format) if opt.format else "None"))
        lines.append("        deprecated: %s," % deprecated)
        lines.append("        overrides: &[%s]," % overrides)
        lines.append("    },")
    lines.append("];")
    lines.append("")

    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def _command_internal(name, opt_by_name):
    # Commands carry `internal: true` in config.yaml's command mapping; read it back.
    return name in _INTERNAL_COMMANDS


def _overrides(name, opt, opt_by_name, hlp):
    base_depend = render_depend(opt.depend)
    base_internal = opt.internal
    cmd_over = command_overrides(opt)

    entries = []
    # Commands that document the option differently.
    documented = set()
    for cmd_hlp in hlp["cmd_list"]:
        opt_hlp = _find_hlp(cmd_hlp.opt_list, name)
        if opt_hlp is None:
            continue
        documented.add(cmd_hlp.name)

    all_cmds = set(cmd_over.keys()) | documented
    for cmd_name in sorted(all_cmds):
        over = cmd_over.get(cmd_name, {})
        internal = over.get("internal", base_internal)

        cmd_depend_raw = over.get("depend")
        cmd_depend = None
        if cmd_depend_raw is not None:
            cmd_depend = render_depend(_raw_depend(cmd_depend_raw))
        if cmd_depend == base_depend:
            cmd_depend = None

        cmd_hlp = _find_hlp(hlp["cmd_list"], cmd_name)
        opt_hlp = _find_hlp(cmd_hlp.opt_list, name) if cmd_hlp else None

        summary = None
        description = None
        if opt_hlp is not None:
            summary = rust_str(render_xml(opt_hlp.summary))
            description = rust_str(render_xml(opt_hlp.description)) if opt_hlp.description is not None else "None"

        if internal == base_internal and opt_hlp is None and cmd_depend is None:
            continue

        entries.append(
            "HelpOptionOverrideData { command: \"%s\", internal: %s, summary: %s, description: %s, depend: %s }"
            % (cmd_name, "true" if internal else "false", summary, description, rust_str(cmd_depend))
        )

    return ", ".join(entries)


# Internal commands, read from config.yaml so this stays in step with the declaration.
_INTERNAL_COMMANDS = set()

# Resolved option table, set by load_config() and used by render_depend().
_OPT_BY_NAME = {}


def main():
    global _INTERNAL_COMMANDS
    cfg = _load_yaml(CONFIG_YAML)
    _INTERNAL_COMMANDS = {n for n, d in cfg["command"].items() if isinstance(d, dict) and d.get("internal")}

    opt_by_name, command_names = load_config()

    tree = ET.parse(REFERENCE_XML)
    xml = tree.getroot()
    hlp = parse_help(xml, opt_by_name)

    emit(hlp, opt_by_name, command_names, OUTPUT_RS)
    sys.stderr.write("wrote %s (%d commands, %d options)\n" % (OUTPUT_RS, len(command_names), len(opt_by_name)))


if __name__ == "__main__":
    main()
