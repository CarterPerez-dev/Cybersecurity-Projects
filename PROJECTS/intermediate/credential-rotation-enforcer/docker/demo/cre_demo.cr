# ===================
# ©AngelaMos | 2026
# cre_demo.cr
#
# cre with a policy of its own, for the Docker demo
#
# The policy rotates every credential once a minute. It needs a binary of its
# own, because every .cr file in policies/ becomes part of the real one.
#
# Connects to:
#   demo.sh - builds it as bin/cre-demo and runs it
#   cli.cr - dispatch runs the command
#   dsl.cr - has the policy keyword
# ===================

require "../../src/cre/cli/cli"
require "../../src/cre/policy/dsl"

include CRE::Policy::Dsl

policy "demo" do
  description "Rotates everything once a minute, so that there is something to watch"
  match { |_credential| true }
  max_age 1.minute
  enforce :rotate_immediately
end

exit CRE::Cli.dispatch(ARGV)
