# ===================
# ©AngelaMos | 2026
# seed_examples.cr
# ===================

require "../../src/cre/engine/delivery"
require "../../src/cre/persistence/persistence"
require "./cli"

module SeedExamples
  STATEMENTS = File.read("CONFIGURATION.md").scan(/```sql\n(INSERT INTO credentials.*?)```/m).map(&.[1])

  def self.should_be_rotatable(persist : CRE::Persistence::Persistence) : Nil
    persist.credentials.unreadable.should be_empty
    credentials = persist.credentials.all
    credentials.map(&.kind).sort!.should eq CRE::Domain::CredentialKind.values.sort!

    CliSpec.workspace(CliSpec::EVERY_INTEGRATION) do
      CliSpec.with_worker do |worker|
        credentials.each do |credential|
          rotator = worker.rotator_for_kind(credential.kind).not_nil!
          rotator.can_rotate?(credential).should be_true
          credential.tags.keys.should contain CRE::Engine::Delivery::TAG if rotator.needs_delivery?
        end
      end
    end
  end
end
