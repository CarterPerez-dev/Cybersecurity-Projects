# ===================
# ©AngelaMos | 2026
# rotate_spec.cr
#
# Tests for 'cre rotate' with a fake Vault
#
# Tests:
#   Without one of the two keys nothing is issued and nothing is revoked
#   The same holds for a malformed setting
#   A kind without a rotator is a mistake in the configuration
#   An audit log that took no entry is reported, and the exit code says so
#   The audit log names the account that ran it, and who used sudo
#   A rotation that was cut off raises an alert, and the new one goes on
#   One that has ended without an entry in the audit log gets its entry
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

private def rotation_of(credential : CRE::Domain::Credential, state : CRE::Persistence::RotationState, started_at : Time = Time.utc - 1.day) : CRE::Persistence::RotationRecord
  CRE::Persistence::RotationRecord.new(
    id: UUID.random, credential_id: credential.id, rotator_kind: :vault_dynamic, state: state,
    started_at: started_at, completed_at: nil, failure_reason: nil,
  )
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
        result.errors.should contain variable
        vault.issued.should be_empty
        vault.revoked.should be_empty
      end
    end
  end

  {"CRE_HTTP_CONNECT_TIMEOUT_S", "CRE_HTTP_READ_TIMEOUT_S", "CRE_AUDIT_FAILURE_MODE"}.each do |variable|
    it "issues and revokes nothing when #{variable} is malformed" do
      CliSpec.workspace(KEYED.merge({variable => "soon"})) do
        vault = FakeVault.new
        credential = seed(FakeVault.credential({"current_lease_id" => "in-use"}))

        result = CliSpec.run("rotate", credential.id)

        result.code.should eq 78
        result.errors.should contain "#{variable} must be"
        vault.issued.should be_empty
        vault.revoked.should be_empty
      end
    end
  end

  it "ends with 2 when the audit log took no entry, even if it may go on without one" do
    CliSpec.workspace(KEYED.merge({"CRE_AUDIT_FAILURE_MODE" => "warn"})) do
      vault = FakeVault.new
      credential = seed(FakeVault.credential({"current_lease_id" => "in-use"}))
      CliSpec.with_database(&.db.exec("CREATE TRIGGER disk_full BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'disk full'); END"))

      result = CliSpec.run("rotate", credential.id)

      result.code.should eq 2
      result.output.should match /^rotation completed$.*^the audit log is INCOMPLETE/m
      vault.revoked.should eq ["in-use"]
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

  it "shows the alert about a rotation that was cut off once, before the result of the new one" do
    CliSpec.workspace(KEYED) do
      FakeVault.new
      credential = seed(FakeVault.credential)
      CliSpec.with_database(&.rotations.insert(rotation_of(credential, :verifying)))

      result = CliSpec.run("rotate", credential.id)

      result.code.should eq 0
      result.output.should match /^critical alert: rotation \S+ for credential #{credential.id} was interrupted while Verifying.*^rotation completed$/m
      result.output.scan("critical alert").size.should eq 1
      CliSpec.with_database(&.audit.of_type("rotation.failed", 10).size.should(eq(1)))
    end
  end

  it "first records how the rotation before has ended, if the audit log does not know that" do
    CliSpec.workspace(KEYED) do
      FakeVault.new
      credential = seed(FakeVault.credential)
      earlier = rotation_of(credential, :committing)
      CliSpec.with_database do |persist|
        persist.rotations.insert(earlier)
        persist.rotations.update_state(earlier.id, :completed)
        persist.db.exec("UPDATE rotations SET completed_at = started_at")
      end

      CliSpec.run("rotate", credential.id).code.should eq 0

      CliSpec.with_database do |persist|
        entries = persist.audit.range(1_i64, persist.audit.latest_seq)
        entries.first.payload.should contain earlier.id.to_s
        entries.count(&.event_type.==("rotation.completed")).should eq 2
        persist.rotations.unrecorded.should be_empty
      end
    end
  end

  it "stops when a rotation of the credential is already running" do
    CliSpec.workspace(KEYED) do
      vault = FakeVault.new
      credential = seed(FakeVault.credential({"current_lease_id" => "in-use"}))
      CliSpec.with_database(&.rotations.insert(rotation_of(credential, :verifying, started_at: Time.utc)))

      result = CliSpec.run("rotate", credential.id)

      result.code.should eq 1
      result.errors.should contain "credential #{credential.id} is already being rotated"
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

  it "tells an integration that is not configured from a rotation that has failed" do
    CliSpec.workspace(KEYED.reject("VAULT_TOKEN")) do
      credential = seed(FakeVault.credential)

      result = CliSpec.run("rotate", credential.id)

      result.code.should eq 78
      result.errors.should contain "no rotator is configured for VaultDynamic"
      CliSpec.with_database(&.db.query_one("SELECT count(*) FROM rotations", as: Int64).should(eq(0)))
    end
  end

  it "stops on a database that does not exist and does not create it" do
    CliSpec.workspace(KEYED) do |directory|
      CliSpec.run("rotate", UUID.random, "--db=missing.db").code.should eq 78
      Dir.children(directory).should be_empty
    end
  end
end
