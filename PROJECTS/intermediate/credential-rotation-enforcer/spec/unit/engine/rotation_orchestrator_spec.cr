# ===================
# ©AngelaMos | 2026
# rotation_orchestrator_spec.cr
#
# Tests for one rotation from start to end, and for the ways it can fail
#
# Tests:
#   A success publishes every event and stores the new version encrypted
#   A failure before commit withdraws the new secret and keeps the old one
#   The new login is in its deliver_to file before the old one is revoked
#   A failed commit ends as Inconsistent, and the next rotation revokes the rest
#   Of two processes at the same moment only one issues a login
#
# Connects to:
#   rotation_orchestrator.cr - the code under test
#   fake_vault.cr, fake_github.cr - issue secrets and know which still work
#   env_file.cr, vault_dynamic.cr, github_pat.cr - the rotators
#   secret_store.cr - opens the stored version
# ===================

require "../../spec_helper"
require "../../support/fake_github"
require "../../support/fake_vault"
require "../../../src/cre/engine/rotation_orchestrator"
require "../../../src/cre/engine/secret_store"
require "../../../src/cre/persistence/sqlite/sqlite_persistence"
require "../../../src/cre/rotators/env_file"
require "../../../src/cre/rotators/github_pat"
require "../../../src/cre/rotators/vault_dynamic"
require "../../../src/cre/crypto/envelope"
require "../../../src/cre/crypto/kek"

WebMock.allow_net_connect = false

private def drain(ch : ::Channel(CRE::Events::Event)) : Array(CRE::Events::Event)
  out = [] of CRE::Events::Event
  loop do
    select
    when ev = ch.receive
      out << ev
    else
      break
    end
  end
  out
end

private def env_credential(path : String, key : String) : CRE::Domain::Credential
  CRE::Domain::Credential.new(
    id: UUID.random,
    external_id: "#{path}::#{key}",
    kind: CRE::Domain::CredentialKind::EnvFile,
    name: key,
    tags: {"path" => path, "key" => key} of String => String,
  )
end

private def fresh_persistence(credential : CRE::Domain::Credential) : CRE::Persistence::Sqlite::SqlitePersistence
  persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
  persist.migrate!
  persist.credentials.insert(credential)
  persist
end

private def test_envelope : CRE::Crypto::Envelope
  ENV["TEST_KEK_ROT"] = "0" * 64
  CRE::Crypto::Envelope.new(CRE::Crypto::Kek::EnvKek.new("TEST_KEK_ROT", version: 1))
ensure
  ENV.delete("TEST_KEK_ROT")
end

private def rotate(persist, credential, rotator, envelope : CRE::Crypto::Envelope? = test_envelope) : CRE::Persistence::RotationState
  bus = CRE::Engine::EventBus.new
  bus.run
  CRE::Engine::RotationOrchestrator.new(bus, persist, envelope).run(credential, rotator)
ensure
  bus.try(&.stop)
end

private def vault_rotator : CRE::Rotators::VaultDynamicRotator
  CRE::Rotators::VaultDynamicRotator.new(CRE::Vault::Client.new(addr: FakeVault::ADDRESS, token: "t"))
end

private def github_rotator : CRE::Rotators::GithubPatRotator
  CRE::Rotators::GithubPatRotator.new(CRE::Github::Client.new(token: "admin", api_base: FakeGithub::API_BASE))
end

private class ContestedRotations < CRE::Persistence::Sqlite::RotationsRepo
  def initialize(db : DB::Database, @competitor : CRE::Persistence::RotationRecord)
    super(db)
  end

  def in_flight : Array(CRE::Persistence::RotationRecord)
    seen = super
    insert(@competitor)
    seen
  end
end

class CRE::Persistence::Sqlite::SqlitePersistence
  setter rotations : RotationsRepo?
end

describe CRE::Engine::RotationOrchestrator do
  it "issues nothing when another process starts to rotate the credential at the same moment" do
    WebMock.reset
    vault = FakeVault.new
    cred = FakeVault.credential({"current_lease_id" => "in-use"})
    persist = fresh_persistence(cred)
    competitor = CRE::Persistence::RotationRecord.new(
      id: UUID.random, credential_id: cred.id, rotator_kind: :vault_dynamic, state: :generating,
      started_at: Time.utc, completed_at: nil, failure_reason: nil,
    )
    persist.rotations = ContestedRotations.new(persist.db, competitor)

    expect_raises(CRE::Engine::RotationInFlight, cred.id.to_s) { rotate(persist, cred, vault_rotator) }

    vault.issued.should be_empty
    vault.revoked.should be_empty
    persist.db.query_all("SELECT id FROM rotations", as: String).should eq [competitor.id.to_s]
  ensure
    persist.try(&.close)
  end

  it "publishes the full event sequence on success" do
    tmp = File.tempfile("cre_rot_") { |f| f << "K=v\n" }
    cred = env_credential(tmp.path, "K")

    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
    persist.migrate!
    persist.credentials.insert(cred)

    bus = CRE::Engine::EventBus.new
    ch = bus.subscribe
    bus.run

    orchestrator = CRE::Engine::RotationOrchestrator.new(bus, persist)
    state = orchestrator.run(cred, CRE::Rotators::EnvFileRotator.new)

    sleep 0.1.seconds
    state.completed?.should be_true

    events = drain(ch).map(&.class.name)
    events.should contain "CRE::Events::RotationStarted"
    events.count("CRE::Events::RotationStepCompleted").should eq 4
    events.should contain "CRE::Events::RotationCompleted"
    events.should_not contain "CRE::Events::RotationFailed"

    persist.rotations.in_flight.size.should eq 0
  ensure
    bus.try(&.stop)
    persist.try(&.close)
    tmp.try(&.delete)
  end

  it "handles a rotator that raises during apply via rollback" do
    tmp = File.tempfile("cre_rot_fail_") { |f| f << "K=v\n" }
    cred = env_credential(tmp.path, "K")

    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
    persist.migrate!
    persist.credentials.insert(cred)

    bus = CRE::Engine::EventBus.new
    ch = bus.subscribe
    bus.run

    failing = FailingRotator.new
    state = CRE::Engine::RotationOrchestrator.new(bus, persist).run(cred, failing)
    sleep 0.1.seconds

    state.failed?.should be_true
    failing.rolled_back?.should be_true

    events = drain(ch).map(&.class.name)
    events.should contain "CRE::Events::RotationStepFailed"
    events.should contain "CRE::Events::RotationFailed"
  ensure
    bus.try(&.stop)
    persist.try(&.close)
    tmp.try(&.delete)
  end

  it "records why a rotation failed, even when only the cause of the error says it" do
    cred = env_credential("/nowhere", "K")
    persist = fresh_persistence(cred)
    error = Exception.new(cause: IO::Error.new("connection reset by the API"))

    rotate(persist, cred, FailingRotator.new(error)).failed?.should be_true

    persist.db.query_one("SELECT failure_reason FROM rotations", as: String?).should eq "connection reset by the API"
  ensure
    persist.try(&.close)
  end

  it "bumps credential.last_rotated_at on successful rotation" do
    tmp = File.tempfile("cre_rot_anchor_") { |f| f << "K=v\n" }
    cred = env_credential(tmp.path, "K")
    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
    persist.migrate!
    persist.credentials.insert(cred)

    bus = CRE::Engine::EventBus.new
    bus.run

    floor = Time.utc.at_beginning_of_second
    state = CRE::Engine::RotationOrchestrator.new(bus, persist).run(cred, CRE::Rotators::EnvFileRotator.new)
    sleep 0.05.seconds
    state.completed?.should be_true

    refreshed = persist.credentials.find(cred.id).not_nil!
    refreshed.last_rotated_at.not_nil!.should be >= floor
    refreshed.rotation_anchor.should be >= floor
  ensure
    bus.try(&.stop)
    persist.try(&.close)
    tmp.try(&.delete)
  end

  it "writes an encrypted credential_version when an Envelope is configured" do
    ENV["TEST_KEK_ROT"] = "0" * 64
    kek = CRE::Crypto::Kek::EnvKek.new("TEST_KEK_ROT", version: 1)
    envelope = CRE::Crypto::Envelope.new(kek)

    tmp = File.tempfile("cre_rot_env_") { |f| f << "K=v\n" }
    cred = env_credential(tmp.path, "K")
    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
    persist.migrate!
    persist.credentials.insert(cred)

    bus = CRE::Engine::EventBus.new
    bus.run

    state = CRE::Engine::RotationOrchestrator.new(bus, persist, envelope).run(cred, CRE::Rotators::EnvFileRotator.new)
    sleep 0.05.seconds
    state.completed?.should be_true

    versions = persist.versions.for_credential(cred.id)
    versions.size.should eq 1
    v = versions.first
    v.kek_version.should eq 1
    v.algorithm_id.should eq CRE::Crypto::ALGORITHM_AES_256_GCM
    v.ciphertext.size.should be > 0
    v.metadata.should eq({"key" => "K"})

    plaintext = CRE::Engine::SecretStore.new(persist, envelope).open(cred, v)
    File.read(tmp.path).should contain "K=#{String.new(plaintext)}"

    refreshed = persist.credentials.find(cred.id).not_nil!
    refreshed.current_version_id.should eq v.id
  ensure
    ENV.delete("TEST_KEK_ROT")
    bus.try(&.stop)
    persist.try(&.close)
    tmp.try(&.delete)
  end

  it "marks rotation Inconsistent when commit step fails" do
    tmp = File.tempfile("cre_rot_commit_fail_") { |f| f << "K=v\n" }
    cred = env_credential(tmp.path, "K")
    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
    persist.migrate!
    persist.credentials.insert(cred)

    bus = CRE::Engine::EventBus.new
    ch = bus.subscribe
    bus.run

    state = CRE::Engine::RotationOrchestrator.new(bus, persist).run(cred, CommitFailingRotator.new)
    sleep 0.05.seconds

    state.should eq CRE::Persistence::RotationState::Inconsistent
    persist.rotations.in_flight.size.should eq 0
    persist.credentials.find(cred.id).not_nil!.last_rotated_at.should be_nil

    types = drain(ch).map(&.class.name)
    types.should contain "CRE::Events::AlertRaised"
  ensure
    bus.try(&.stop)
    persist.try(&.close)
    tmp.try(&.delete)
  end

  it "keeps an edit made to the credential while its rotation was running" do
    tmp = File.tempfile("cre_rot_edit_", &.<<("K=v\n"))
    cred = env_credential(tmp.path, "K")
    persist = fresh_persistence(cred)
    persist.db.exec("UPDATE credentials SET name = 'renamed', tags = ? WHERE id = ?", cred.tags.merge({"team" => "new"}).to_json, cred.id.to_s)

    rotate(persist, cred, CRE::Rotators::EnvFileRotator.new).completed?.should be_true

    stored = persist.credentials.find(cred.id).not_nil!
    stored.name.should eq "renamed"
    stored.tag("team").should eq "new"
  ensure
    persist.try(&.close)
    tmp.try(&.delete)
  end

  describe "with a secret that is issued by another system" do
    before_each { WebMock.reset }

    it "revokes the Vault lease of the rotation before, every time" do
      vault = FakeVault.new
      cred = FakeVault.credential
      persist = fresh_persistence(cred)

      3.times { rotate(persist, persist.credentials.find(cred.id).not_nil!, vault_rotator).completed?.should be_true }

      vault.issued.size.should eq 3
      vault.revoked.should eq [vault.lease(1), vault.lease(2)]
    ensure
      persist.try(&.close)
    end

    it "leaves one live GitHub token however often it rotates" do
      github = FakeGithub.new
      cred = FakeGithub.credential
      persist = fresh_persistence(cred)

      3.times { rotate(persist, persist.credentials.find(cred.id).not_nil!, github_rotator).completed?.should be_true }

      github.live.keys.should eq [100_003_i64]
    ensure
      persist.try(&.close)
    end

    it "completes when the old GitHub token is already gone" do
      github = FakeGithub.new(live: {} of Int64 => String)
      cred = FakeGithub.credential
      persist = fresh_persistence(cred)

      rotate(persist, cred, github_rotator).completed?.should be_true
      github.live.size.should eq 1
    ensure
      persist.try(&.close)
    end

    it "puts the new login into the deliver_to file before it revokes the old one" do
      target = File.tempfile("cre_deliver_", &.<<("old login"))
      vault = FakeVault.new
      delivered_by_then = [] of String
      vault.on_revoke = ->(_lease_id : String) { delivered_by_then << File.read(target.path); nil }
      cred = FakeVault.credential({"current_lease_id" => "in-use", "deliver_to" => target.path})
      persist = fresh_persistence(cred)

      rotate(persist, cred, vault_rotator).completed?.should be_true

      vault.revoked.should eq ["in-use"]
      delivered_by_then.map { |text| JSON.parse(text)["username"].as_s }.should eq ["v-app-1"]
    ensure
      persist.try(&.close)
      target.try(&.delete)
    end

    it "withdraws the new login and keeps the old one when it cannot be delivered" do
      vault = FakeVault.new
      cred = FakeVault.credential({"current_lease_id" => "in-use", "deliver_to" => "/nonexistent/login.json"})
      persist = fresh_persistence(cred)

      rotate(persist, cred, vault_rotator).failed?.should be_true

      vault.revoked.should eq [vault.lease(1)]
      persist.credentials.find(cred.id).not_nil!.current_version_id.should be_nil
      persist.versions.for_credential(cred.id).all?(&.revoked?).should be_true
    ensure
      persist.try(&.close)
    end

    it "withdraws the new login and keeps the old one when it cannot be stored" do
      vault = FakeVault.new
      cred = FakeVault.credential({"current_lease_id" => "in-use"})
      persist = fresh_persistence(cred)
      persist.db.exec("CREATE TRIGGER disk_full BEFORE INSERT ON credential_versions BEGIN SELECT RAISE(ABORT, 'disk full'); END")

      rotate(persist, cred, vault_rotator).failed?.should be_true
      vault.revoked.should eq [vault.lease(1)]

      persist.db.exec("DROP TRIGGER disk_full")
      rotate(persist, cred, vault_rotator).completed?.should be_true
      vault.revoked.should eq [vault.lease(1), "in-use"]
    ensure
      persist.try(&.close)
    end

    it "leaves a delivered login in place and says where it is stored when the old one cannot be revoked" do
      target = File.tempfile("cre_deliver_", &.<<("old login"))
      vault = FakeVault.new
      vault.protected_leases << "in-use"
      cred = FakeVault.credential({"current_lease_id" => "in-use", "deliver_to" => target.path})
      persist = fresh_persistence(cred)
      bus = CRE::Engine::EventBus.new
      events = bus.subscribe
      bus.run

      state = CRE::Engine::RotationOrchestrator.new(bus, persist, test_envelope).run(cred, vault_rotator)
      sleep 0.05.seconds

      state.inconsistent?.should be_true
      JSON.parse(File.read(target.path))["username"].should eq "v-app-1"
      version = persist.versions.for_credential(cred.id).first
      version.revoked?.should be_false
      alert = drain(events).compact_map(&.as?(CRE::Events::AlertRaised)).first
      alert.message.should contain version.id.to_s
    ensure
      bus.try(&.stop)
      persist.try(&.close)
      target.try(&.delete)
    end

    it "does not mark a login as withdrawn that it could not revoke" do
      vault = FakeVault.new
      vault.protected_leases << vault.lease(1)
      cred = FakeVault.credential({"current_lease_id" => "in-use", "deliver_to" => "/nonexistent/login.json"})
      persist = fresh_persistence(cred)

      rotate(persist, cred, vault_rotator).failed?.should be_true

      persist.versions.for_credential(cred.id).first.revoked?.should be_false
    ensure
      persist.try(&.close)
    end

    it "still names the version before when a rotation cannot be marked as completed" do
      FakeVault.new
      cred = FakeVault.credential
      persist = fresh_persistence(cred)
      rotate(persist, cred, vault_rotator).completed?.should be_true
      first = persist.credentials.find(cred.id).not_nil!
      persist.db.exec("CREATE TRIGGER disk_full BEFORE UPDATE ON rotations WHEN NEW.state = 'Completed' BEGIN SELECT RAISE(ABORT, 'disk full'); END")

      rotate(persist, first, vault_rotator).inconsistent?.should be_true

      persist.credentials.find(cred.id).not_nil!.previous_version_id.should eq first.current_version_id
    ensure
      persist.try(&.close)
    end

    it "counts the credential as rotated once the new login is in use, even if the old one is still valid" do
      vault = FakeVault.new
      vault.protected_leases << "in-use"
      cred = FakeVault.credential({"current_lease_id" => "in-use"})
      persist = fresh_persistence(cred)

      rotate(persist, cred, vault_rotator).inconsistent?.should be_true

      stored = persist.credentials.find(cred.id).not_nil!
      stored.last_rotated_at.should_not be_nil
      stored.current_version_id.should eq persist.versions.for_credential(cred.id).first.id
    ensure
      persist.try(&.close)
    end

    it "revokes with the next rotation the Vault leases it could not revoke before" do
      vault = FakeVault.new
      cred = FakeVault.credential({"current_lease_id" => "in-use"})
      persist = fresh_persistence(cred)
      vault.protected_leases << "in-use"
      2.times { rotate(persist, persist.credentials.find(cred.id).not_nil!, vault_rotator).inconsistent?.should be_true }
      vault.protected_leases.clear

      2.times { rotate(persist, persist.credentials.find(cred.id).not_nil!, vault_rotator).completed?.should be_true }

      vault.revoked.should eq ["in-use", vault.lease(1), vault.lease(2), vault.lease(3)]
    ensure
      persist.try(&.close)
    end

    it "revokes with the next rotation the GitHub tokens it could not revoke before" do
      github = FakeGithub.new
      cred = FakeGithub.credential
      persist = fresh_persistence(cred)
      github.protected_tokens << 12345_i64
      rotate(persist, cred, github_rotator).inconsistent?.should be_true
      github.protected_tokens.clear

      rotate(persist, persist.credentials.find(cred.id).not_nil!, github_rotator).completed?.should be_true

      github.live.keys.should eq [100_002_i64]
    ensure
      persist.try(&.close)
    end

    it "withdraws the new login when the bus is closed before the old one was replaced" do
      vault = FakeVault.new
      cred = FakeVault.credential({"current_lease_id" => "in-use"})
      persist = fresh_persistence(cred)
      bus = CRE::Engine::EventBus.new
      bus.run
      vault.on_issue = -> { bus.stop }

      expect_raises(CRE::Engine::EventBus::Closed) do
        CRE::Engine::RotationOrchestrator.new(bus, persist, test_envelope).run(cred, vault_rotator)
      end

      vault.revoked.should eq [vault.lease(1)]
      persist.db.query_one("SELECT state, failure_reason FROM rotations", as: {String, String}).should eq({"Failed", CRE::Engine::EventBus::Closed.new.message})
    ensure
      persist.try(&.close)
    end

    it "issues nothing when there is no key to store the new login under" do
      vault = FakeVault.new
      cred = FakeVault.credential({"current_lease_id" => "in-use"})
      persist = fresh_persistence(cred)

      rotate(persist, cred, vault_rotator, envelope: nil).failed?.should be_true

      vault.issued.should be_empty
      vault.revoked.should be_empty
    ensure
      persist.try(&.close)
    end
  end
end

class CommitFailingRotator < CRE::Rotators::Rotator
  def kind : Symbol
    :env_file
  end

  def can_rotate?(c : CRE::Domain::Credential) : Bool
    _ = c
    true
  end

  def generate(c : CRE::Domain::Credential) : CRE::Domain::NewSecret
    _ = c
    CRE::Domain::NewSecret.new(ciphertext: "x".to_slice)
  end

  def apply(c : CRE::Domain::Credential, s : CRE::Domain::NewSecret) : Nil
    _ = {c, s}
  end

  def verify(c : CRE::Domain::Credential, s : CRE::Domain::NewSecret) : Bool
    _ = {c, s}
    true
  end

  def commit(c : CRE::Domain::Credential, s : CRE::Domain::NewSecret) : Nil
    _ = {c, s}
    raise CRE::Rotators::RotatorError.new("commit network 503")
  end
end

class FailingRotator < CRE::Rotators::Rotator
  getter? rolled_back = false

  def initialize(@error : Exception = CRE::Rotators::RotatorError.new("apply boom"))
  end

  def kind : Symbol
    :env_file
  end

  def can_rotate?(c : CRE::Domain::Credential) : Bool
    _ = c
    true
  end

  def generate(c : CRE::Domain::Credential) : CRE::Domain::NewSecret
    _ = c
    CRE::Domain::NewSecret.new(ciphertext: "x".to_slice)
  end

  def apply(c : CRE::Domain::Credential, s : CRE::Domain::NewSecret) : Nil
    _ = {c, s}
    raise @error
  end

  def verify(c : CRE::Domain::Credential, s : CRE::Domain::NewSecret) : Bool
    _ = {c, s}
    true
  end

  def commit(c : CRE::Domain::Credential, s : CRE::Domain::NewSecret) : Nil
    _ = {c, s}
  end

  def rollback_apply(c : CRE::Domain::Credential, s : CRE::Domain::NewSecret) : Nil
    _ = {c, s}
    @rolled_back = true
  end
end
