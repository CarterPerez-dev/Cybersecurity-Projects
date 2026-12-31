# ===================
# ©AngelaMos | 2026
# rotator_spec.cr
#
# Test that every kind of credential has a rotator
#
# It fails for a new kind until bootstrap.cr registers a rotator for it and
# EVERY_INTEGRATION has the variables that turn it on.
#
# Connects to:
#   credential.cr - has the kinds
#   bootstrap.cr - registers the rotators
#   cli.cr (support) - has EVERY_INTEGRATION and the worker
# ===================

require "../../spec_helper"
require "../../support/cli"

describe CRE::Rotators::Rotator do
  it "exists for every kind of credential once the integrations are configured" do
    CliSpec.workspace(CliSpec::EVERY_INTEGRATION) do
      CliSpec.with_worker do |worker|
        without_rotator = CRE::Domain::CredentialKind.values.select { |kind| worker.rotator_for_kind(kind).nil? }
        without_rotator.should be_empty
      end
    end
  end
end
