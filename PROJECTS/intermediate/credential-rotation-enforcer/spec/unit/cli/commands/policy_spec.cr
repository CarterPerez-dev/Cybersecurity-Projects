# ===================
# ©AngelaMos | 2026
# policy_spec.cr
#
# Tests for 'cre policy list' and 'cre policy show'
#
# Tests:
#   The action is spelled as in a policy file, in text and in JSON
#   show names the channels of a policy, or says that it tells all of them
#
# Connects to:
#   policy.cr (commands) - the code under test
#   daemon.cr (support) - makes the policies
#   cli.cr (support) - runs cre
# ===================

require "../../../spec_helper"
require "../../../support/cli"
require "../../../support/daemon"

describe CRE::Cli::Commands::Policy do
  before_each { CRE::Policy.clear_registry! }
  after_each { CRE::Policy.clear_registry! }

  it "spells the action the way a policy file does" do
    CRE::Policy::REGISTRY << DaemonSpec.policy("env-files")
    CliSpec.run("policy", "list").output.should contain "enforce=rotate_immediately"
    CliSpec.run("policy", "list", "--output=json").output.should contain %("enforce":"rotate_immediately")
    CliSpec.run("policy", "show", "env-files").output.should contain "enforce: rotate_immediately"
  end

  it "shows which notifiers a policy names, and that a policy without any goes to all of them" do
    CRE::Policy::REGISTRY << DaemonSpec.policy("quiet", &.notify_via(:structured_log)) << DaemonSpec.policy("loud")
    CliSpec.run("policy", "show", "quiet").output.should contain "notify:  structured_log"
    CliSpec.run("policy", "show", "loud").output.should contain "notify:  (every channel)"
  end
end
