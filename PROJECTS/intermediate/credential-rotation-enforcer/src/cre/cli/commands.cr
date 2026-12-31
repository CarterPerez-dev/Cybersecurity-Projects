# ===================
# ©AngelaMos | 2026
# commands.cr
#
# Loads every subcommand for cli.cr
#
# None of them requires option_parser or output.cr, although they use both:
# cli.cr loads these two as well.
# ===================

require "./commands/run"
require "./commands/watch"
require "./commands/check"
require "./commands/rotate"
require "./commands/secret"
require "./commands/policy"
require "./commands/export"
require "./commands/audit"
require "./commands/verify_bundle"
require "./commands/migrate"
require "./commands/demo"
require "./commands/tui_demo"
require "./commands/version"
