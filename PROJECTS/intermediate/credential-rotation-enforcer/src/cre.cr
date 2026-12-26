# ===================
# ©AngelaMos | 2026
# cre.cr
# ===================

require "./cre/version"
require "./cre/cli/cli"
require "../policies/*"

exit CRE::Cli.dispatch(ARGV)
