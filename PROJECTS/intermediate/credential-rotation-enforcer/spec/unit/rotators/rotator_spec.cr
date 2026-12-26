# ===================
# ©AngelaMos | 2026
# rotator_spec.cr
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
