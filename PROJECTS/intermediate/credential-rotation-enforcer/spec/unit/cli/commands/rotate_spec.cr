# ===================
# ©AngelaMos | 2026
# rotate_spec.cr
#
# Tests for 'cre rotate' with a fake Vault
#
# Tests:
#   Without one of the two keys nothing is issued and nothing is revoked
#   The audit log names the account that ran it, and who used sudo
#   A rotation that was cut off raises an alert and starts over
#   A rotation that is still running stops the command
#   The new login is stored, and the command says how to read it
#
# Connects to:
#   rotate.cr - the code under test
#   fake_vault.cr - issues logins and keeps a list of the revoked ones
#   cli.cr (support) - runs cre in an empty folder
# ===================

require "../../../spec_helper"
require "../../../support/cli"
require "../../../support/fake_vault"

WebMock.allow_net_connect = false

private VAULT = {"VAULT_ADDR" => FakeVault::ADDRESS, "VAULT_TOKEN" => "t"}
private KEYED = VAULT.merge({"CRE_KEK_HEX" => CliSpec::KEK_HEX, "CRE_HMAC_KEY_HEX" => CliSpec::HMAC_KEY_HEX})

private def seed(credential : CRE::Domain::Credential) : CRE::Domain::Credential
  CliSpec.with_database(&.credentials.insert(credential))
  credential
end

describe CRE::Cli::Commands::Rotate do
  before_each { WebMock.reset }

  {"CRE_KEK_HEX", "CRE_HMAC_KEY_HEX"}.each do |variable|
    it "issues and revokes nothing when #{variable} is missing" do
      CliSpec.workspace(KEYED.reject(variable)) do
        vault = FakeVault.new
        credential = seed(FakeVault.credential({"current_lease_id" => "in-use"}))

        result = CliSpec.run("rotate", credential.id, "--db=sqlite:cre.db")

        result.code.should eq 78
        result.output.should contain variable
        vault.issued.should be_empty
        vault.revoked.should be_empty
      end
    end
  end

  it "records the rotation in the audit log under the account that ran it" do
    CliSpec.workspace(KEYED) do
      vault = FakeVault.new
      credential = seed(FakeVault.credential({"current_lease_id" => "in-use"}))
      CliSpec.run("rotate", credential.id).code.should eq 0
      vault.protected_leases << vault.lease(1)
      CliSpec.run("rotate", credential.id).code.should eq 2

      CliSpec.with_database do |persist|
        entries = persist.audit.range(1_i64, persist.audit.latest_seq).select(&.target_id.==(credential.id))
        entries.map(&.event_type).uniq!.should eq ["rotation.step.completed", "rotation.completed", "rotation.step.failed", "rotation.failed"]
        entries.map(&.actor).uniq!.should eq [CRE::Cli::Bootstrap.cli_actor]
      end
      CliSpec.run("audit", "verify").code.should eq 0
    end
  end

  it "records under the same name as cre secret show who started it through sudo" do
    CliSpec.workspace(KEYED.merge({"SUDO_USER" => "alice"})) do
      FakeVault.new
      credential = seed(FakeVault.credential)
      CliSpec.run("rotate", credential.id).code.should eq 0
      CliSpec.run("secret", "show", credential.id).code.should eq 0

      CliSpec.with_database do |persist|
        entries = persist.audit.for_target(credential.id, 10)
        entries.map(&.event_type).should contain "secret.read"
        entries.map(&.actor).uniq!.size.should eq 1
        entries.first.actor.should match /\Acli:\S+ \(sudo: alice\)\z/
      end
    end
  end

  it "shows the alert about a rotation that was cut off before the result of the new one" do
    CliSpec.workspace(KEYED) do
      FakeVault.new
      credential = seed(FakeVault.credential)
      CliSpec.with_database(&.rotations.insert(CRE::Persistence::RotationRecord.new(
        id: UUID.random, credential_id: credential.id, rotator_kind: :vault_dynamic, state: :verifying,
        started_at: Time.utc - 1.day, completed_at: nil, failure_reason: nil,
      )))

      result = CliSpec.run("rotate", credential.id)

      result.code.should eq 0
      result.output.should match /^critical alert: rotation \S+ for credential #{credential.id} was interrupted while Verifying.*^rotation completed$/m
    end
  end

  it "stops when a rotation of the credential is already running" do
    CliSpec.workspace(KEYED) do
      vault = FakeVault.new
      credential = seed(FakeVault.credential({"current_lease_id" => "in-use"}))
      CliSpec.with_database(&.rotations.insert(CRE::Persistence::RotationRecord.new(
        id: UUID.random, credential_id: credential.id, rotator_kind: :vault_dynamic, state: :verifying,
        started_at: Time.utc, completed_at: nil, failure_reason: nil,
      )))

      result = CliSpec.run("rotate", credential.id)

      result.code.should eq 1
      result.output.should contain credential.id.to_s
      vault.issued.should be_empty
    end
  end

  it "stores the new secret, revokes the old one and says how to read the new one" do
    CliSpec.workspace(KEYED) do
      vault = FakeVault.new
      credential = seed(FakeVault.credential({"current_lease_id" => "in-use"}))

      result = CliSpec.run("rotate", credential.id, "--db=cre.db")

      result.code.should eq 0
      result.output.should contain "cre secret show #{credential.id}"
      vault.revoked.should eq ["in-use"]
      CliSpec.with_database { |persist| persist.versions.for_credential(credential.id).size.should eq 1 }
    end
  end

  it "says how to read the new secret when the old one could not be revoked" do
    CliSpec.workspace(KEYED) do
      vault = FakeVault.new
      vault.protected_leases << "in-use"
      credential = seed(FakeVault.credential({"current_lease_id" => "in-use"}))

      result = CliSpec.run("rotate", credential.id, "--db=cre.db")

      result.code.should eq 2
      result.output.should contain "cre secret show #{credential.id}"
      JSON.parse(CliSpec.run("secret", "show", credential.id).output)["username"].should eq "v-app-1"
    end
  end

  it "stops on a database that does not exist and does not create it" do
    CliSpec.workspace(KEYED) do |directory|
      CliSpec.run("rotate", UUID.random, "--db=missing.db").code.should eq 78
      Dir.children(directory).should be_empty
    end
  end
end
