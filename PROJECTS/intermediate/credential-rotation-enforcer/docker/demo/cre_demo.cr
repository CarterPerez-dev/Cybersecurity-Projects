# ===================
# ©AngelaMos | 2026
# cre_demo.cr
# ===================

require "../../src/cre/cli/cli"
require "../../src/cre/policy/dsl"

include CRE::Policy::Dsl

# In a binary of its own, because every policy under policies/ ends up in the real one.
policy "demo" do
  description "Rotates everything once a minute, so that there is something to watch"
  match { |_credential| true }
  max_age 1.minute
  enforce :rotate_immediately
end

exit CRE::Cli.dispatch(ARGV)
