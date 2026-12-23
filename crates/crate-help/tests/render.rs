//! Unit tests for the help renderer, including the upstream `helpRenderText()` vectors.
//!
//! The wrapping vectors come from `test/src/module/command/helpTest.c` (the "helpRenderText() and
//! helpRenderSummary()" block), so the renderer is pinned to the reference behaviour without a
//! binary in the loop.

use crate_config::parse::cfg_parse_command_name;
use crate_help::data::{HELP_COMMANDS, HELP_OPTIONS};
use crate_help::help_render_text;

/// The exact vectors from `helpTest.c`.
#[test]
fn help_render_text_matches_upstream_vectors() {
    assert_eq!(
        help_render_text("this is a short sentence", false, false, 0, false, 80),
        "this is a short sentence",
        "one line"
    );

    assert_eq!(
        help_render_text("this is a short sentence", false, false, 4, false, 14),
        "this is a\n    short\n    sentence",
        "three lines, no indent first"
    );

    assert_eq!(
        help_render_text("this is a short sentence", true, true, 4, true, 132),
        "    this is a short sentence\n\n    FOR BETA TESTING ONLY. DO NOT USE IN PRODUCTION.",
        "beta feature"
    );

    assert_eq!(
        help_render_text(
            "This is a short paragraph.\n\nHere is another one.",
            true,
            false,
            2,
            true,
            16
        ),
        "  This is a\n  short\n  paragraph.\n\n  Here is\n  another one.\n\n  FOR INTERNAL\n  USE ONLY. DO\n  NOT USE IN\n  PRODUCTION.",
        "two paragraphs, indent first, internal"
    );
}

/// An empty paragraph renders as a blank line, not as indented whitespace (the indent is only
/// added when the part is non-empty, `help.c:145`).
#[test]
fn help_render_text_blank_paragraph_is_not_indented() {
    assert_eq!(
        help_render_text("one\n\ntwo", false, false, 2, true, 80),
        "  one\n\n  two"
    );
}

/// The option set and the command set are exactly the generated configuration metadata, so a new
/// option appears in help without a second registration step and help cannot list an option the
/// rest of the program does not know (the same property the ticket requires).
#[test]
fn help_option_and_command_sets_match_config_metadata() {
    let help_options: std::collections::BTreeSet<&str> =
        HELP_OPTIONS.iter().map(|opt| opt.name).collect();
    let config_options: std::collections::BTreeSet<&str> = crate_config::OPTION_BY_IDX
        .iter()
        .map(|&opt| crate_config::parse::cfg_parse_option_name(opt))
        .collect();

    assert_eq!(
        help_options, config_options,
        "help options must be exactly the config options"
    );
    assert_eq!(HELP_OPTIONS.len(), crate_config::CFG_OPTION_TOTAL);

    let help_commands: std::collections::BTreeSet<&str> =
        HELP_COMMANDS.iter().map(|cmd| cmd.name).collect();
    let config_commands: std::collections::BTreeSet<&str> = crate_config::COMMAND_BY_IDX
        .iter()
        .map(|&cmd| cfg_parse_command_name(cmd))
        .collect();

    assert_eq!(
        help_commands, config_commands,
        "help commands must be exactly the config commands"
    );
    assert_eq!(HELP_COMMANDS.len(), crate_config::CFG_COMMAND_TOTAL);
}

/// Every option has help: a general summary/description, or command-specific help for the
/// commands that document it (an option only the commands document, e.g. `archive-expire-before`,
/// has no general text). This is what the generator's `_validate()` guarantees.
#[test]
fn every_option_has_text() {
    for opt in HELP_OPTIONS {
        // An internal option is never listed, so it needs no help.
        if opt.internal {
            continue;
        }
        let general = !opt.summary.is_empty() && !opt.description.is_empty();
        let command = opt
            .overrides
            .iter()
            .any(|over| over.summary.is_some() && over.description.is_some());
        assert!(
            general || command,
            "option '{}' has neither general nor command help",
            opt.name
        );
    }
}
