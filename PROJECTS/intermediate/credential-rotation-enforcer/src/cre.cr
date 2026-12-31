# ===================
# ©AngelaMos | 2026
# cre.cr
#
# Entry point of the cre binary, with the policies compiled in
#
# Every .cr file directly in policies/ becomes part of the program, files in its
# subfolders do not. A fresh clone has only an example there, so its binary
# enforces nothing. The policies register when the program starts, before any
# command runs, so an incomplete one stops every command.
#
# Connects to:
#   cli.cr - dispatch runs the command and returns the exit code
#   policies/ - the policy files
#   shard.yml - names this file as the program to build
#   compiled_policies_spec.cr - builds it with two policy files and runs it
# ===================

require "./cre/version"
require "./cre/cli/cli"
require "../policies/*"

exit CRE::Cli.dispatch(ARGV)
