# ===================
# ©AngelaMos | 2026
# secret_spec.cr
#
# Tests for 'cre secret show', after two rotations with a fake Vault
#
# Tests:
#   The current login is printed, or the one that --version names
#   The read is recorded, and nothing is printed when that fails
#   A swapped ciphertext and a version of another credential do not open
#   Log lines go to stderr, because stdout carries the secret
#   Both keys are needed
#
# Connects to:
#   secret.cr - the code under test
#   rotate.cr - stores the versions that are read here
#   fake_vault.cr - issues the logins
#   cli.cr (support) - runs cre in an empty folder
# ===================

require "../../../spec_helper"
require "../../../support/cli"
require "../../../support/fake_vault"

WebMock.allow_net_connect = false

private KEYED = {
  "CRE_KEK_HEX" => CliSpec::KEK_HEX, "CRE_HMAC_KEY_HEX" => CliSpec::HMAC_KEY_HEX,
  "VAULT_ADDR" => FakeVault::ADDRESS, "VAULT_TOKEN" => "t",
}

private def after_two_rotations(& : UUID ->) : Nil
  CliSpec.workspace(KEYED) do
    FakeVault.new
    credential = FakeVault.credential
    CliSpec.with_database(&.credentials.insert(credential))
    2.times { CliSpec.run("rotate", credential.id).code.should eq 0 }
    yield credential.id
  end
end

private def versions_of(id : UUID) : {UUID, UUID}
  CliSpec.with_database do |persist|
    credential = persist.credentials.find(id).not_nil!
    return {credential.previous_version_id.not_nil!, credential.current_version_id.not_nil!}
  end
  raise "unreachable"
end

describe CRE::Cli::Commands::Secret do
  before_each { WebMock.reset }

  it "prints the login a rotation stored" do
    after_two_rotations do |id|
      result = CliSpec.run("secret", "show", id)
      result.code.should eq 0
      JSON.parse(result.output).should eq({"username" => "v-app-2", "password" => "password-2"})
    end
  end

  it "prints an older login when its version is named" do
    after_two_rotations do |id|
      previous, _ = versions_of(id)
      JSON.parse(CliSpec.run("secret", "show", id, "--version=#{previous}").output)["username"].should eq "v-app-1"
      CliSpec.run("secret", "show", id, "--version=#{UUID.random}").code.should eq 1
    end
  end

  it "records who read which version" do
    after_two_rotations do |id|
      _, current = versions_of(id)
      CliSpec.run("secret", "show", id)
      CliSpec.with_database do |persist|
        entry = persist.audit.newest.not_nil!
        entry.event_type.should eq "secret.read"
        entry.target_id.should eq id
        entry.actor.should start_with "cli:"
        entry.payload.should contain current.to_s
      end
      CliSpec.run("audit", "verify").code.should eq 0
    end
  end

  it "prints nothing when the read cannot be recorded" do
    after_two_rotations do |id|
      CliSpec.with_database(&.db.exec("CREATE TRIGGER disk_full BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'disk full'); END"))
      result = CliSpec.run("secret", "show", id)
      result.code.should eq 1
      result.output.should_not contain "password-2"
    end
  end

  it "does not open a version whose ciphertext was swapped for an older one" do
    after_two_rotations do |id|
      previous, current = versions_of(id)
      CliSpec.with_database(&.db.exec(
        "UPDATE credential_versions SET (ciphertext, dek_wrapped) = (SELECT ciphertext, dek_wrapped FROM credential_versions WHERE id = ?) WHERE id = ?",
        previous.to_s, current.to_s,
      ))
      result = CliSpec.run("secret", "show", id)
      result.code.should eq 1
      result.output.should_not contain "password-1"
    end
  end

  it "does not take another credential's version for one of its own" do
    after_two_rotations do |id|
      other = CRE::Domain::Credential.new(
        id: UUID.random, external_id: "other", kind: :env_file, name: "other", tags: {} of String => String,
      )
      CliSpec.with_database(&.credentials.insert(other))
      _, version = versions_of(id)

      result = CliSpec.run("secret", "show", other.id, "--version=#{version}")
      result.code.should eq 1
      result.output.should contain "has no version #{version}"
    end
  end

  it "sends log lines to stderr, because stdout carries the secret" do
    after_two_rotations do |id|
      CliSpec.run("secret", "show", id)
      Log.for("cre.audit").backend.as(Log::IOBackend).io.should be STDERR
    end
  end

  it "says so when there is nothing to show" do
    CliSpec.workspace(KEYED) do
      credential = FakeVault.credential
      CliSpec.with_database(&.credentials.insert(credential))
      CliSpec.run("secret", "show", credential.id).code.should eq 1
      CliSpec.run("secret", "show", UUID.random).code.should eq 1
      CliSpec.run("secret", "show").code.should eq 64
    end
  end

  {"CRE_KEK_HEX", "CRE_HMAC_KEY_HEX"}.each do |variable|
    it "needs #{variable}" do
      after_two_rotations do |id|
        ENV.delete(variable)
        result = CliSpec.run("secret", "show", id)
        result.code.should eq 78
        result.output.should contain variable
      end
    end
  end
end
