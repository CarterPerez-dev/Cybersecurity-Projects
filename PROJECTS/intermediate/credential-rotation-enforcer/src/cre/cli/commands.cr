# ===================
# ©AngelaMos | 2026
# commands.cr
#
# Loads every subcommand for cli.cr
#
# None of them requires output.cr, although check.cr and policy.cr use it:
# cli.cr loads that one as well.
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
