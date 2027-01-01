# ===================
# ©AngelaMos | 2026
# rotation_orchestrator_spec.cr
#
# Tests for one rotation from start to end, and for the ways it can fail
#
# cut_off brings the database into the state that a crash leaves behind. The
# rotation stops for ever in the middle of a request to Vault, and its row is
# made so old that the next rotation takes over. take_over makes a whole second
# rotation while the first one is asleep, so that the first one then wakes up
# and goes on where it was.
#
# Tests:
#   A success publishes every event and stores the new version encrypted
#   A failure before commit withdraws the new secret and keeps the old one
#   The new login is in its deliver_to file before the old one is revoked
#   A failed commit ends as Inconsistent, and the next rotation revokes the rest
#   After a crash the next rotation revokes what the one before had issued
#   The alert about a crash only names a login of the rotation that was cut off
#   It names it even if somebody has broken the row of the credential
#   It goes where the request of that rotation allows, whoever raises it
#   One rotation that cannot be closed does not keep the others open
#   Whoever wakes up after a takeover changes nothing, wherever that was
#   Files are replaced while no other process can take over
#   A file that was replaced counts as in use, even if the database fails then
#   Of two processes at the same moment only one issues a login
#   The requests of a rotation end before another process may take over
#
# Connects to:
#   rotation_orchestrator.cr - the code under test
#   fake_vault.cr, fake_github.cr, fake_secrets_manager.cr - issue secrets
#   env_file.cr, vault_dynamic.cr, github_pat.cr, aws_secrets.cr - the rotators
#   secret_store.cr - opens the stored version
#   contested_database.cr - lets another process step in before a change
#   daemon.cr (support) - has the database, and waits for the events
# ===================

require "file_utils"
require "log/spec"
require "../../spec_helper"
require "../../support/contested_database"
require "../../support/daemon"
require "../../support/fake_github"
require "../../support/fake_secrets_manager"
require "../../support/fake_vault"
require "../../support/stub_rotator"
require "../../../src/cre/engine/rotation_orchestrator"
require "../../../src/cre/engine/secret_store"
require "../../../src/cre/rotators/aws_secrets"
require "../../../src/cre/rotators/env_file"
require "../../../src/cre/rotators/github_pat"
require "../../../src/cre/rotators/vault_dynamic"
require "../../../src/cre/crypto/envelope"
require "../../../src/cre/crypto/kek"

WebMock.allow_net_connect = false

private alias Database = CRE::Persistence::Sqlite::SqlitePersistence
private alias State = CRE::Persistence::RotationState

private CHANGES_WITH_DELIVERY  = {1 => "stores its login", 2 => "delivers it", 3 => "records that it is in use"}
private CHANGES_OF_AN_ENV_FILE = {1 => "stores its value", 2 => "replaces the file"}

private def with_env_file(& : String, CRE::Domain::Credential, Database ->) : Nil
  directory = File.tempname("cre_rot_")
  Dir.mkdir(directory)
  path = File.join(directory, ".env")
  File.write(path, "K=v\n")
  credential = DaemonSpec.credential(age: 1.day, tags: {"path" => path, "key" => "K"})
  DaemonSpec.database(credential) { |persist| yield path, credential, persist }
ensure
  FileUtils.rm_rf(directory) if directory
end

private def with_login(tags = {} of String => String, & : FakeVault, CRE::Domain::Credential, Database ->) : Nil
  vault = FakeVault.new
  credential = FakeVault.credential({"current_lease_id" => "in-use"}.merge(tags))
  DaemonSpec.database(credential) { |persist| yield vault, credential, persist }
end

private def with_delivered_login(& : FakeVault, CRE::Domain::Credential, Database, String ->) : Nil
  file = File.tempfile("cre_deliver_", &.<<("old login"))
  with_login({"deliver_to" => file.path}) { |vault, credential, persist| yield vault, credential, persist, file.path }
ensure
  file.try(&.delete)
end

private def test_envelope : CRE::Crypto::Envelope
  ENV["TEST_KEK_ROT"] = "0" * 64
  CRE::Crypto::Envelope.new(CRE::Crypto::Kek::EnvKek.new("TEST_KEK_ROT", version: 1))
ensure
  ENV.delete("TEST_KEK_ROT")
end

private def events_of(persist, envelope : CRE::Crypto::Envelope? = test_envelope, & : CRE::Engine::RotationOrchestrator ->) : Array(CRE::Events::Event)
  bus = CRE::Engine::EventBus.new
  events = bus.subscribe
  bus.run
  yield CRE::Engine::RotationOrchestrator.new(bus, persist, envelope)
  DaemonSpec.published(bus, events)
ensure
  bus.try(&.stop)
end

private def outcome(persist, credential, rotator, envelope : CRE::Crypto::Envelope? = test_envelope, origin : CRE::Events::Origin = CRE::Events::Origin.new) : {State, Array(CRE::Events::Event)}
  state = nil
  events = events_of(persist, envelope) { |orchestrator| state = orchestrator.run(credential, rotator, origin) }
  {state.not_nil!, events}
end

private def rotate(persist, credential, rotator, envelope : CRE::Crypto::Envelope? = test_envelope) : State
  outcome(persist, credential, rotator, envelope).first
end

private def told_about(events : Array(CRE::Events::Event)) : Array(CRE::Policy::Channel)
  CRE::Policy::Channel.values.select { |channel| events.any?(&.notifies?(channel)) }
end

private def steps(events : Array(CRE::Events::Event)) : Array({String, Symbol?})
  events.map do |event|
    step = case event
           when CRE::Events::RotationStepStarted, CRE::Events::RotationStepCompleted, CRE::Events::RotationStepFailed then event.step
           end
    {event.class.name.lchop("CRE::Events::"), step}
  end
end

private def stored(persist, credential) : CRE::Domain::Credential
  persist.credentials.find(credential.id).not_nil!
end

private def rotations(persist) : Array({String, String?})
  persist.db.query_all("SELECT state, failure_reason FROM rotations ORDER BY rowid", as: {String, String?})
end

private def ended_as(persist) : {String, String?}
  rotations(persist).last
end

private def opened(persist, credential) : String
  version = persist.versions.find(stored(persist, credential).current_version_id.not_nil!).not_nil!
  String.new(CRE::Engine::SecretStore.new(persist.versions, test_envelope).open(credential, version))
end

private def refuse_state(persist, state : State) : Nil
  persist.db.exec("CREATE TRIGGER disk_full BEFORE UPDATE ON rotations WHEN NEW.state = '#{state}' BEGIN SELECT RAISE(ABORT, 'disk full'); END")
end

private def make_old(persist) : Nil
  persist.db.exec("UPDATE rotations SET started_at = ?", (Time.utc - CRE::Rotators::Rotator::TIME_LIMIT).to_rfc3339)
end

private def cut_off(persist, credential, vault : FakeVault, *, while_issuing : Bool, channels = [] of CRE::Policy::Channel) : Nil
  stuck = false
  if while_issuing
    vault.on_issue = -> { stuck = true; sleep; nil }
  else
    vault.on_revoke = ->(_lease_id : String) { stuck = true; sleep; nil }
  end
  spawn { outcome(persist, credential, vault_rotator, origin: CRE::Events::Origin.new(channels: channels)) }
  DaemonSpec.wait_until { stuck }
  vault.on_issue = -> { }
  vault.on_revoke = ->(_lease_id : String) { }
  make_old(persist)
end

private def take_over(persist, credential, rotator) : Nil
  persist.before_change = ->(_number : Int32) { }
  make_old(persist)
  rotate(persist, credential, rotator).completed?.should be_true
end

private def taken_over_before(change : Int32, persist, credential, rotator, other_rotator) : State
  persist.before_change = ->(number : Int32) { take_over(persist, credential, other_rotator) if number == change; nil }
  state = rotate(persist, credential, rotator)
  persist.db.query_all("SELECT state FROM rotations ORDER BY rowid", as: String).should eq ["Inconsistent", "Completed"]
  state
end

private def should_hold_the_second_login(vault : FakeVault, persist, credential, path : String) : Nil
  now = stored(persist, credential)
  now.pending_version_id.should be_nil
  now.tag("current_lease_id").should eq vault.lease(2)
  (["in-use"] + vault.issued - vault.revoked).should eq [vault.lease(2)]
  JSON.parse(File.read(path))["username"].should eq "v-app-2"
  opened(persist, credential).should eq File.read(path)
end

private def contents_around_each_change(persist, path : String, & : ->) : Array({String, String})
  before, after = [] of String, [] of String
  persist.before_change = ->(_number : Int32) { before << File.read(path); nil }
  persist.after_change = ->(_number : Int32) { after << File.read(path); nil }
  yield
  before.zip(after)
end

private def vault_rotator : CRE::Rotators::VaultDynamicRotator
  CRE::Rotators::VaultDynamicRotator.new(CRE::Vault::Client.new(addr: FakeVault::ADDRESS, token: "t"))
end

private def github_rotator : CRE::Rotators::GithubPatRotator
  CRE::Rotators::GithubPatRotator.new(CRE::Github::Client.new(token: "admin", api_base: FakeGithub::API_BASE))
end

private def aws_rotator : CRE::Rotators::AwsSecretsRotator
  CRE::Rotators::AwsSecretsRotator.new(CRE::Aws::SecretsManagerClient.new(access_key_id: "AKID", secret_access_key: "secret", region: "us-east-1"))
end

private class BrokenRotator < StubRotator
  getter? withdrawn = false

  def initialize(@broken : Symbol, @error : Exception = CRE::Rotators::RotatorError.new("the API said no"))
    super()
  end

  def apply(c : CRE::Domain::Credential, s : CRE::Domain::NewSecret) : Nil
    _ = {c, s}
    raise @error if @broken == :apply
  end

  def commit(c : CRE::Domain::Credential, s : CRE::Domain::NewSecret) : Nil
    _ = {c, s}
    raise @error if @broken == :commit
  end

  def rollback_apply(c : CRE::Domain::Credential, s : CRE::Domain::NewSecret) : Nil
    _ = {c, s}
    @withdrawn = true
  end
end

private class ClockedRotator < StubRotator
  getter time_for_the_steps : Time::Span?
  getter time_to_withdraw : Time::Span?

  def generate(c : CRE::Domain::Credential) : CRE::Domain::NewSecret
    @time_for_the_steps = time_left
    super
  end

  def rollback_apply(c : CRE::Domain::Credential, s : CRE::Domain::NewSecret) : Nil
    _ = {c, s}
    @time_to_withdraw = time_left
  end

  private def time_left : Time::Span?
    Fiber.current.http_deadline.try { |deadline| deadline - Time.instant }
  end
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
  before_each { WebMock.reset }

  it "publishes the full event sequence on success" do
    with_env_file do |_path, credential, persist|
      _, events = outcome(persist, credential, CRE::Rotators::EnvFileRotator.new)

      steps(events).should eq [
        {"RotationStarted", nil},
        {"RotationStepStarted", :generate}, {"RotationStepCompleted", :generate},
        {"RotationStepStarted", :apply}, {"RotationStepCompleted", :apply},
        {"RotationStepStarted", :verify}, {"RotationStepCompleted", :verify},
        {"RotationStepStarted", :commit}, {"RotationStepCompleted", :commit},
        {"RotationCompleted", nil},
      ]
      ended_as(persist).should eq({"Completed", nil})
    end
  end

  it "withdraws the new secret when it cannot be applied" do
    DaemonSpec.database(DaemonSpec.credential) do |persist|
      rotator = BrokenRotator.new(:apply)

      _, events = outcome(persist, persist.credentials.all.first, rotator)

      rotator.withdrawn?.should be_true
      steps(events).last(3).should eq [{"RotationStepStarted", :apply}, {"RotationStepFailed", :apply}, {"RotationFailed", nil}]
      ended_as(persist).should eq({"Failed", "the API said no"})
    end
  end

  it "records why a rotation failed, even when only the cause of the error says it" do
    DaemonSpec.database(DaemonSpec.credential) do |persist|
      error = Exception.new(cause: IO::Error.new("connection reset by the API"))

      rotate(persist, persist.credentials.all.first, BrokenRotator.new(:apply, error))

      ended_as(persist).should eq({"Failed", "connection reset by the API"})
    end
  end

  it "bumps credential.last_rotated_at on successful rotation" do
    with_env_file do |_path, credential, persist|
      floor = Time.utc.at_beginning_of_second

      rotate(persist, credential, CRE::Rotators::EnvFileRotator.new).completed?.should be_true

      stored(persist, credential).last_rotated_at.not_nil!.should be >= floor
      stored(persist, credential).rotation_anchor.should be >= floor
    end
  end

  it "writes an encrypted credential_version when an Envelope is configured" do
    with_env_file do |path, credential, persist|
      rotate(persist, credential, CRE::Rotators::EnvFileRotator.new).completed?.should be_true

      version = persist.versions.for_credential(credential.id).first
      version.kek_version.should eq 1
      version.algorithm_id.should eq CRE::Crypto::ALGORITHM_AES_256_GCM
      version.metadata.should eq({"key" => "K"})
      stored(persist, credential).current_version_id.should eq version.id
      stored(persist, credential).pending_version_id.should be_nil
      secret = opened(persist, credential)
      File.read(path).should eq "K=#{secret}\n"
      String.new(version.ciphertext).should_not contain secret
      persist.db.query_all("SELECT id FROM rotations", as: String).should eq [version.id.to_s]
    end
  end

  it "counts a value as current only together with the end of its rotation" do
    with_env_file do |path, credential, persist|
      refuse_state(persist, State::Completed)

      rotate(persist, credential, CRE::Rotators::EnvFileRotator.new).inconsistent?.should be_true

      File.read(path).should_not eq "K=v\n"
      stored(persist, credential).current_version_id.should be_nil
      stored(persist, credential).pending_version_id.should eq persist.versions.for_credential(credential.id).first.id
      stored(persist, credential).last_rotated_at.should be_nil
    end
  end

  it "has only failed when it could not replace the .env file, because the old value is still in use" do
    with_env_file do |path, credential, persist|
      persist.before_change = ->(number : Int32) { File.write(path, "K='a\nb'\n") if number == 2; nil }

      rotate(persist, credential, CRE::Rotators::EnvFileRotator.new).failed?.should be_true

      File.read(path).should eq "K='a\nb'\n"
      Dir.children(File.dirname(path)).should eq [".env"]
      persist.versions.for_credential(credential.id).map(&.revoked?).should eq [true]
      stored(persist, credential).pending_version_id.should be_nil
    end
  end

  it "replaces a .env file while no other process can take over" do
    with_env_file do |path, credential, persist|
      contents = contents_around_each_change(persist, path) do
        rotate(persist, credential, CRE::Rotators::EnvFileRotator.new).completed?.should be_true
      end

      contents.should eq [{"K=v\n", "K=v\n"}, {"K=v\n", File.read(path)}]
    end
  end

  it "says that the new value may be in use when the database loses the change that replaced the .env file" do
    with_env_file do |_path, credential, persist|
      persist.after_change = ->(number : Int32) { number == 2 ? raise("the server is gone") : nil }

      state, events = outcome(persist, credential, CRE::Rotators::EnvFileRotator.new)

      state.inconsistent?.should be_true
      version = persist.versions.for_credential(credential.id).first
      version.revoked?.should be_false
      events[-2].as(CRE::Events::AlertRaised).message.should end_with "the server is gone; the new secret is stored as version #{version.id}"
      stored(persist, credential).pending_version_id.should eq version.id
    end
  end

  CHANGES_OF_AN_ENV_FILE.each do |change, task|
    it "leaves a .env file alone when it was asleep before it #{task} and another process has taken over" do
      with_env_file do |path, credential, persist|
        state = taken_over_before(change, persist, credential, CRE::Rotators::EnvFileRotator.new, CRE::Rotators::EnvFileRotator.new)

        state.failed?.should be_true
        File.read(path).should eq "K=#{opened(persist, credential)}\n"
        Dir.children(File.dirname(path)).should eq [".env"]
        stored(persist, credential).pending_version_id.should be_nil
      end
    end
  end

  it "ends as Inconsistent with an alert when the commit fails" do
    DaemonSpec.database(DaemonSpec.credential) do |persist|
      credential = persist.credentials.all.first
      rotator = BrokenRotator.new(:commit)

      state, events = outcome(persist, credential, rotator)

      state.inconsistent?.should be_true
      rotator.withdrawn?.should be_false
      steps(events).last(3).should eq [{"RotationStepFailed", :commit}, {"AlertRaised", nil}, {"RotationFailed", nil}]
      ended_as(persist).should eq({"Inconsistent", "the API said no"})
      stored(persist, credential).last_rotated_at.should be_nil
    end
  end

  it "ends its requests in time for the withdrawal, and that before another process may take over" do
    DaemonSpec.database(DaemonSpec.credential) do |persist|
      rotator = ClockedRotator.new(verified: false)

      rotate(persist, persist.credentials.all.first, rotator).failed?.should be_true

      rotator.time_for_the_steps.not_nil!.should be_close(12.minutes, 1.minute)
      rotator.time_to_withdraw.not_nil!.should be_close(3.minutes, 1.minute)
      Fiber.current.http_deadline.should be_nil
    end
  end

  describe "with a secret that is issued by another system" do
    it "keeps an edit made to the credential while its rotation was running" do
      with_login do |vault, credential, persist|
        vault.on_issue = -> do
          edited = stored(persist, credential)
          persist.credentials.update(edited.copy_with(name: "renamed", tags: edited.tags.merge({"team" => "new"})))
        end

        rotate(persist, credential, vault_rotator).completed?.should be_true

        stored(persist, credential).name.should eq "renamed"
        stored(persist, credential).tag("team").should eq "new"
        stored(persist, credential).tag("current_lease_id").should eq vault.lease(1)
      end
    end

    it "revokes the login that is in use now, not the one from when the rotation was requested" do
      with_login do |vault, requested, persist|
        persist.credentials.update(requested.copy_with(tags: requested.tags.merge({"current_lease_id" => "rotated-since"})))

        rotate(persist, requested, vault_rotator).completed?.should be_true

        vault.revoked.should eq ["rotated-since"]
      end
    end

    it "issues nothing when another process starts to rotate the credential at the same moment" do
      with_login do |vault, credential, persist|
        competitor = CRE::Persistence::RotationRecord.new(
          id: UUID.random, credential_id: credential.id, rotator_kind: :vault_dynamic, state: :generating,
          started_at: Time.utc, completed_at: nil, failure_reason: nil,
        )
        persist.rotations = ContestedRotations.new(persist.db, competitor)

        expect_raises(CRE::Engine::RotationInFlight, credential.id.to_s) { rotate(persist, credential, vault_rotator) }

        vault.issued.should be_empty
        vault.revoked.should be_empty
        persist.db.query_all("SELECT id FROM rotations", as: String).should eq [competitor.id.to_s]
      end
    end

    it "revokes the Vault lease of the rotation before, every time" do
      with_login do |vault, credential, persist|
        3.times { rotate(persist, credential, vault_rotator).completed?.should be_true }

        vault.revoked.should eq ["in-use", vault.lease(1), vault.lease(2)]
      end
    end

    it "leaves one live GitHub token however often it rotates" do
      github = FakeGithub.new
      credential = FakeGithub.credential
      DaemonSpec.database(credential) do |persist|
        3.times { rotate(persist, credential, github_rotator).completed?.should be_true }

        github.live.keys.should eq [100_003_i64]
      end
    end

    it "completes when the old GitHub token is already gone" do
      github = FakeGithub.new(live: {} of Int64 => String)
      credential = FakeGithub.credential
      DaemonSpec.database(credential) do |persist|
        rotate(persist, credential, github_rotator).completed?.should be_true

        github.live.size.should eq 1
      end
    end

    it "puts the new login into the deliver_to file before it revokes the old one" do
      with_delivered_login do |vault, credential, persist, path|
        delivered_by_then = [] of String
        vault.on_revoke = ->(_lease_id : String) { delivered_by_then << File.read(path); nil }

        rotate(persist, credential, vault_rotator).completed?.should be_true

        vault.revoked.should eq ["in-use"]
        delivered_by_then.map { |text| JSON.parse(text)["username"].as_s }.should eq ["v-app-1"]
      end
    end

    it "replaces the deliver_to file while no other process can take over" do
      with_delivered_login do |_vault, credential, persist, path|
        contents = contents_around_each_change(persist, path) do
          rotate(persist, credential, vault_rotator).completed?.should be_true
        end

        delivered = File.read(path)
        contents.should eq [{"old login", "old login"}, {"old login", delivered}, {delivered, delivered}]
      end
    end

    it "names the stored login as pending, and both leases, until the old one is revoked" do
      with_login do |vault, credential, persist|
        meanwhile = [] of CRE::Domain::Credential
        vault.on_revoke = ->(_lease_id : String) { meanwhile << stored(persist, credential); nil }

        rotate(persist, credential, vault_rotator).completed?.should be_true

        version = persist.versions.for_credential(credential.id).first
        meanwhile.map(&.pending_version_id).should eq [version.id]
        meanwhile.map(&.current_version_id).should eq [nil]
        meanwhile.map(&.tag("current_lease_id")).should eq ["in-use,#{vault.lease(1)}"]
        stored(persist, credential).pending_version_id.should be_nil
        stored(persist, credential).current_version_id.should eq version.id
        stored(persist, credential).tag("current_lease_id").should eq vault.lease(1)
      end
    end

    it "stores no login that the credential does not name" do
      with_login do |vault, credential, persist|
        persist.db.exec("CREATE TRIGGER disk_full BEFORE UPDATE ON credentials BEGIN SELECT RAISE(ABORT, 'disk full'); END")

        rotate(persist, credential, vault_rotator).failed?.should be_true

        persist.versions.for_credential(credential.id).should be_empty
        vault.revoked.should eq [vault.lease(1)]
        ended_as(persist).should eq({"Failed", "disk full"})
      end
    end

    it "gives the answer of Vault as the reason when Vault refuses to renew the new lease" do
      with_login do |vault, credential, persist|
        vault.may_renew = false

        rotate(persist, credential, vault_rotator).failed?.should be_true

        ended_as(persist).last.not_nil!.should contain "HTTP 403"
        ended_as(persist).last.not_nil!.should contain "permission denied"
        vault.revoked.should eq [vault.lease(1)]
      end
    end

    it "withdraws the new login and keeps the old one when it cannot be delivered" do
      with_login({"deliver_to" => "/nonexistent/login.json"}) do |vault, credential, persist|
        rotate(persist, credential, vault_rotator).failed?.should be_true

        vault.revoked.should eq [vault.lease(1)]
        stored(persist, credential).current_version_id.should be_nil
        stored(persist, credential).pending_version_id.should be_nil
        stored(persist, credential).tags.should eq credential.tags
        persist.versions.for_credential(credential.id).map(&.revoked?).should eq [true]
      end
    end

    it "takes the tag away again that names a login it has withdrawn, if there was none before" do
      FakeVault.new
      credential = FakeVault.credential({"deliver_to" => "/nonexistent/login.json"})
      DaemonSpec.database(credential) do |persist|
        rotate(persist, credential, vault_rotator).failed?.should be_true

        stored(persist, credential).tags.should eq credential.tags
      end
    end

    it "withdraws the new login and keeps the old one when it cannot be stored" do
      with_login do |vault, credential, persist|
        persist.db.exec("CREATE TRIGGER disk_full BEFORE INSERT ON credential_versions BEGIN SELECT RAISE(ABORT, 'disk full'); END")

        rotate(persist, credential, vault_rotator).failed?.should be_true
        vault.revoked.should eq [vault.lease(1)]

        persist.db.exec("DROP TRIGGER disk_full")
        rotate(persist, credential, vault_rotator).completed?.should be_true
        vault.revoked.should eq [vault.lease(1), "in-use"]
      end
    end

    it "delivers no login that it has to withdraw because the database fails" do
      with_delivered_login do |vault, credential, persist, path|
        refuse_state(persist, State::Committing)

        rotate(persist, credential, vault_rotator).failed?.should be_true

        vault.revoked.should eq [vault.lease(1)]
        File.read(path).should eq "old login"
      end
    end

    it "takes no further step and withdraws the new login when another process has closed the rotation in the meantime" do
      with_login do |vault, credential, persist|
        vault.on_issue = -> do
          persist.rotations.update_state(persist.rotations.in_flight.first.id, State::Inconsistent, "interrupted while Generating")
          nil
        end

        state, events = outcome(persist, credential, vault_rotator)

        state.failed?.should be_true
        steps(events).should_not contain({"RotationStepStarted", :apply})
        vault.revoked.should eq [vault.lease(1)]
        ended_as(persist).should eq({"Inconsistent", "interrupted while Generating"})
      end
    end

    it "leaves a delivered login in place and says where it is stored when the old one cannot be revoked" do
      with_delivered_login do |vault, credential, persist, path|
        vault.protected_leases << "in-use"

        state, events = outcome(persist, credential, vault_rotator)

        state.inconsistent?.should be_true
        JSON.parse(File.read(path))["username"].should eq "v-app-1"
        version = persist.versions.for_credential(credential.id).first
        version.revoked?.should be_false
        events[-2].as(CRE::Events::AlertRaised).message.should contain version.id.to_s
      end
    end

    it "leaves a delivered login in place as well when the database loses the change that delivered it" do
      with_delivered_login do |vault, credential, persist, path|
        persist.after_change = ->(number : Int32) { number == 2 ? raise("the server is gone") : nil }

        state, events = outcome(persist, credential, vault_rotator)

        state.inconsistent?.should be_true
        vault.revoked.should be_empty
        opened(persist, credential).should eq File.read(path)
        stored(persist, credential).tag("current_lease_id").should eq "in-use,#{vault.lease(1)}"
        events[-2].as(CRE::Events::AlertRaised).message.should contain "at deliver step: the server is gone"
      end
    end

    it "reports a failed commit even when the database cannot record it" do
      with_login do |vault, credential, persist|
        vault.protected_leases << "in-use"
        refuse_state(persist, State::Inconsistent)

        state, events = outcome(persist, credential, vault_rotator)

        state.inconsistent?.should be_true
        steps(events).last(3).should eq [{"RotationStepFailed", :commit}, {"AlertRaised", nil}, {"RotationFailed", nil}]
      end
    end

    it "says that a login it could not withdraw stays valid, and revokes it with the next rotation" do
      with_login({"deliver_to" => "/nonexistent/login.json"}) do |vault, credential, persist|
        vault.protected_leases << vault.lease(1)

        rotate(persist, credential, vault_rotator).failed?.should be_true

        persist.versions.for_credential(credential.id).map(&.revoked?).should eq [false]
        stored(persist, credential).tag("current_lease_id").should eq "in-use,#{vault.lease(1)}"
        ended_as(persist).last.not_nil!.should end_with "the new secret could not be withdrawn and stays valid"

        vault.protected_leases.clear
        persist.credentials.update(stored(persist, credential).copy_with(tags: stored(persist, credential).tags.reject("deliver_to")))
        rotate(persist, credential, vault_rotator).completed?.should be_true
        vault.revoked.should eq ["in-use", vault.lease(1)]
      end
    end

    it "names no login as one that may be in use when it has given it to nobody" do
      with_login({"deliver_to" => "/nonexistent/login.json"}) do |vault, credential, persist|
        vault.protected_leases << vault.lease(1)

        rotate(persist, credential, vault_rotator).failed?.should be_true

        stored(persist, credential).pending_version_id.should be_nil
      end
    end

    it "does not mark a value as withdrawn whose label AWS does not take away" do
      secrets = FakeSecretsManager.new("old-value")
      secrets.protected_stages << "AWSPENDING"
      credential = FakeSecretsManager.credential({"deliver_to" => "/nonexistent/value"})
      DaemonSpec.database(credential) do |persist|
        rotate(persist, credential, aws_rotator).failed?.should be_true

        persist.versions.for_credential(credential.id).map(&.revoked?).should eq [false]
        ended_as(persist).last.not_nil!.should end_with "the new secret could not be withdrawn and stays valid"
        secrets.value_at("AWSCURRENT").should eq "old-value"
      end
    end

    it "still names the version before when a rotation cannot be marked as completed" do
      with_login do |_vault, credential, persist|
        rotate(persist, credential, vault_rotator).completed?.should be_true
        first = stored(persist, credential)
        refuse_state(persist, State::Completed)

        rotate(persist, credential, vault_rotator).inconsistent?.should be_true

        stored(persist, credential).previous_version_id.should eq first.current_version_id
      end
    end

    it "counts the credential as rotated once the new login is in use, even if the old one is still valid" do
      with_login do |vault, credential, persist|
        vault.protected_leases << "in-use"

        rotate(persist, credential, vault_rotator).inconsistent?.should be_true

        stored(persist, credential).last_rotated_at.should_not be_nil
        stored(persist, credential).current_version_id.should eq persist.versions.for_credential(credential.id).first.id
      end
    end

    it "revokes with the next rotation the Vault leases it could not revoke before" do
      with_login do |vault, credential, persist|
        vault.protected_leases << "in-use"
        2.times { rotate(persist, credential, vault_rotator).inconsistent?.should be_true }
        vault.protected_leases.clear

        2.times { rotate(persist, credential, vault_rotator).completed?.should be_true }

        vault.revoked.should eq ["in-use", vault.lease(1), vault.lease(2), vault.lease(3)]
      end
    end

    it "revokes with the next rotation the GitHub tokens it could not revoke before" do
      github = FakeGithub.new
      credential = FakeGithub.credential
      DaemonSpec.database(credential) do |persist|
        github.protected_tokens << 12345_i64
        rotate(persist, credential, github_rotator).inconsistent?.should be_true
        github.protected_tokens.clear

        rotate(persist, credential, github_rotator).completed?.should be_true

        github.live.keys.should eq [100_002_i64]
      end
    end

    it "revokes the login of a rotation that was cut off once the next one is in use" do
      with_delivered_login do |vault, credential, persist, path|
        cut_off(persist, credential, vault, while_issuing: false)
        left_over = stored(persist, credential).pending_version_id.not_nil!

        state, events = outcome(persist, credential, vault_rotator)

        state.completed?.should be_true
        reason = "interrupted while Committing; the secret it issued is stored as version #{left_over} and may be in use"
        events.first.as(CRE::Events::AlertRaised).message.should end_with "was #{reason}"
        events[1].as(CRE::Events::RotationFailed).reason.should eq reason
        rotations(persist).should eq [{"Inconsistent", reason}, {"Completed", nil}]
        vault.revoked.should eq ["in-use", vault.lease(1)]
        JSON.parse(File.read(path))["username"].should eq "v-app-2"
        stored(persist, credential).pending_version_id.should be_nil
      end
    end

    it "goes on naming the login of a rotation that was cut off while the next ones fail" do
      with_delivered_login do |vault, credential, persist, path|
        cut_off(persist, credential, vault, while_issuing: false)
        left_over = stored(persist, credential).pending_version_id.not_nil!
        delivered = File.read(path)
        File.delete(path)

        rotate(persist, credential, vault_rotator).failed?.should be_true

        vault.revoked.should eq [vault.lease(2)]
        stored(persist, credential).pending_version_id.should eq left_over

        File.write(path, delivered)
        rotate(persist, credential, vault_rotator).completed?.should be_true
        vault.revoked.should eq [vault.lease(2), "in-use", vault.lease(1)]
      end
    end

    it "says that a login may be left when a rotation was cut off before it could store one" do
      with_login do |vault, credential, persist|
        cut_off(persist, credential, vault, while_issuing: true)

        state, events = outcome(persist, credential, vault_rotator)

        state.completed?.should be_true
        reason = "interrupted while Generating; a secret it issued may still be valid"
        events.first.as(CRE::Events::AlertRaised).message.should end_with "was #{reason}"
        events[1].as(CRE::Events::RotationFailed).reason.should eq reason
        rotations(persist).should eq [{"Inconsistent", reason}, {"Completed", nil}]
      end
    end

    it "says so as well when a login is stored that an earlier rotation has issued" do
      with_delivered_login do |vault, credential, persist|
        cut_off(persist, credential, vault, while_issuing: false)
        cut_off(persist, credential, vault, while_issuing: true)

        _, events = outcome(persist, credential, vault_rotator)

        events.first.as(CRE::Events::AlertRaised).message.should end_with "a secret it issued may still be valid"
        vault.revoked.should eq ["in-use", vault.lease(1)]
        stored(persist, credential).tag("current_lease_id").should eq vault.lease(3)
      end
    end

    it "tells about a rotation that was cut off on the channels of that one, and about its own on all of them" do
      with_login do |vault, credential, persist|
        cut_off(persist, credential, vault, while_issuing: true, channels: [CRE::Policy::Channel::StructuredLog])

        _, events = outcome(persist, credential, vault_rotator)

        told_about(events.first(2)).should eq [CRE::Policy::Channel::StructuredLog]
        told_about(events.skip(2)).should eq CRE::Policy::Channel.values
      end
    end

    CHANGES_WITH_DELIVERY.each do |change, task|
      it "changes nothing when it was asleep before it #{task} and another process has taken over" do
        with_delivered_login do |vault, credential, persist, path|
          state = taken_over_before(change, persist, credential, vault_rotator, vault_rotator)

          state.should eq(task == CHANGES_WITH_DELIVERY.last_value ? State::Inconsistent : State::Failed)
          should_hold_the_second_login(vault, persist, credential, path)
        end
      end
    end

    it "changes nothing when it was asleep while Vault revoked the old login and another process has taken over" do
      with_delivered_login do |vault, credential, persist, path|
        vault.on_revoke = ->(_lease_id : String) do
          vault.on_revoke = ->(_lease : String) { }
          take_over(persist, credential, vault_rotator)
        end

        rotate(persist, credential, vault_rotator).inconsistent?.should be_true

        should_hold_the_second_login(vault, persist, credential, path)
      end
    end

    it "issues nothing when the rotation that it wants to take over ends at that very moment" do
      with_login do |vault, credential, persist|
        earlier = CRE::Persistence::RotationRecord.new(
          id: UUID.random, credential_id: credential.id, rotator_kind: :vault_dynamic, state: :committing,
          started_at: Time.utc - 1.hour, completed_at: nil, failure_reason: nil,
        )
        persist.rotations.insert(earlier)
        persist.before_change = ->(_number : Int32) { persist.rotations.update_state(earlier.id, State::Completed); nil }

        expect_raises(CRE::Engine::RotationInFlight, "until this very moment") { rotate(persist, credential, vault_rotator) }

        vault.issued.should be_empty
        ended_as(persist).should eq({"Completed", nil})
      end
    end

    it "withdraws the new login when the bus is closed before the old one was replaced" do
      with_login do |vault, credential, persist|
        bus = CRE::Engine::EventBus.new
        bus.run
        vault.on_issue = -> { bus.stop }

        expect_raises(CRE::Engine::EventBus::Closed) do
          CRE::Engine::RotationOrchestrator.new(bus, persist, test_envelope).run(credential, vault_rotator)
        end

        vault.revoked.should eq [vault.lease(1)]
        ended_as(persist).should eq({"Failed", CRE::Engine::EventBus::Closed.new.message})
      end
    end

    it "records the new login as the current one even if the bus is closed while the old one is revoked" do
      with_login do |vault, credential, persist|
        bus = CRE::Engine::EventBus.new
        bus.run
        vault.on_revoke = ->(_lease_id : String) { bus.stop }

        expect_raises(CRE::Engine::EventBus::Closed) do
          CRE::Engine::RotationOrchestrator.new(bus, persist, test_envelope).run(credential, vault_rotator)
        end

        ended_as(persist).should eq({"Completed", nil})
        stored(persist, credential).current_version_id.should_not be_nil
        stored(persist, credential).tag("current_lease_id").should eq vault.lease(1)
      end
    end

    it "issues nothing when there is no key to store the new login under" do
      with_login do |vault, credential, persist|
        rotate(persist, credential, vault_rotator, envelope: nil).failed?.should be_true

        vault.issued.should be_empty
        vault.revoked.should be_empty
      end
    end
  end

  describe "#close_abandoned_rotations" do
    it "names the login that is stored even if the row of its credential cannot be read" do
      with_delivered_login do |vault, credential, persist|
        cut_off(persist, credential, vault, while_issuing: false)
        left_over = stored(persist, credential).pending_version_id
        persist.db.exec("UPDATE credentials SET tags = json_set(tags, '$.bytes', 32)")
        persist.credentials.all.should be_empty

        events = events_of(persist, &.close_abandoned_rotations)

        events.first.as(CRE::Events::AlertRaised).message.should end_with "the secret it issued is stored as version #{left_over} and may be in use"
        rotations(persist).map(&.first).should eq ["Inconsistent"]
      end
    end

    it "goes on with the next rotation when it cannot close one, and says which one that is" do
      first, second = DaemonSpec.credential, DaemonSpec.credential
      DaemonSpec.database(first, second) do |persist|
        stuck, other = {first, second}.map do |credential|
          CRE::Persistence::RotationRecord.new(
            id: UUID.random, credential_id: credential.id, rotator_kind: :env_file, state: :verifying,
            started_at: Time.utc - 1.hour, completed_at: nil, failure_reason: nil,
          ).tap { |rotation| persist.rotations.insert(rotation) }
        end
        persist.db.exec("CREATE TRIGGER disk_full BEFORE UPDATE ON rotations WHEN NEW.id = '#{stuck.id}' BEGIN SELECT RAISE(ABORT, 'disk full'); END")

        events = [] of CRE::Events::Event
        logged = Log.capture("cre.rotator") { events = events_of(persist, &.close_abandoned_rotations) }

        logged.check(:error, /#{stuck.id} of credential #{first.id}/)
        events.compact_map(&.as?(CRE::Events::RotationFailed).try(&.rotation_id)).should eq [other.id]
        persist.rotations.in_flight.map(&.id).should eq [stuck.id]
      end
    end

    it "tells about a rotation on the channels of the request that had started it" do
      with_login do |vault, credential, persist|
        cut_off(persist, credential, vault, while_issuing: true, channels: [CRE::Policy::Channel::Telegram])

        events = events_of(persist, &.close_abandoned_rotations)

        events.size.should eq 2
        told_about(events).should eq [CRE::Policy::Channel::Telegram]
      end
    end
  end
end
