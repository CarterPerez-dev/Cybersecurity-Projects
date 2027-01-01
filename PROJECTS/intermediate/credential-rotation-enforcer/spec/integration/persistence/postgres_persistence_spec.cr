# ===================
# ©AngelaMos | 2026
# postgres_persistence_spec.cr
#
# Tests for the Postgres adapter, with rotations and the audit log on it
#
# These tests share the database in DATABASE_URL and empty it before each one.
# A session that keeps a row locked is ended by the server after PATIENCE, so a
# test that waits for it without a limit fails instead of hanging.
#
# Tests:
#   Only a database whose name ends in _test counts as one for tests
#   Credentials, versions and the seeds of CONFIGURATION.md can be stored
#   Rows that cannot be read are listed apart from the others
#   The audit tables refuse changes, and lists of entries begin with the newest
#   A credential has one open rotation, however many processes ask for one
#   A rotation that has ended stays as it is, and is listed until it is recorded
#   while_in_flight does all of its block or nothing, for an open rotation only
#   Nobody else can end the rotation or edit its credential while it runs
#   If somebody has ended it while the block was waiting, the block does not run
#   Whoever wakes up after another process has taken over changes nothing
#   A rotation that was cut off is closed while somebody edits its credential
#   One whose row is locked is named and left for later, the others are closed
#   A running one ends in order when somebody keeps it or its credential locked
#   None begins while somebody is deleting its credential and does not commit
#   One that has ended is only listed and marked while nobody has it locked
#   The row of a rotation keeps the channels that may report it
#   A lost connection is replaced, in the middle of a rotation as well
#   The log survives two writers, a locked table and a lost connection
#
# Connects to:
#   postgres_persistence.cr - the adapter under test
#   daemon.cr (support) - wait_until waits for a session that is blocked
#   fake_vault.cr - issues logins, and waits while another process takes over
#   postgres.cr, seed_examples.cr (support) - the test database, the seeds
# ===================

require "file_utils"
require "log/spec"
require "../../spec_helper"
require "../../support/daemon"
require "../../support/fake_vault"
require "../../support/postgres"
require "../../support/seed_examples"
require "../../../src/cre/audit/audit_log"
require "../../../src/cre/audit/batch_sealer"
require "../../../src/cre/crypto/envelope"
require "../../../src/cre/crypto/kek"
require "../../../src/cre/engine/rotation_orchestrator"
require "../../../src/cre/engine/secret_store"
require "../../../src/cre/engine/subscribers/audit_subscriber"
require "../../../src/cre/rotators/env_file"
require "../../../src/cre/rotators/vault_dynamic"

WebMock.allow_net_connect = false

private SEED = Bytes.new(32) { |i| (i + 1).to_u8 }

private LOCK_ROTATION     = "SELECT 1 FROM rotations WHERE id = $1::uuid FOR UPDATE"
private EDIT_CREDENTIAL   = "UPDATE credentials SET name = 'edited' WHERE id = $1::uuid"
private DELETE_CREDENTIAL = "DELETE FROM credentials WHERE id = $1::uuid"
private ALMOST_NO_TIME    = 50.milliseconds
private SOMEBODY_ELSE     = "another session has locked the row"

private def fresh_persistence(lock_patience : Time::Span = DaemonSpec::PATIENCE) : CRE::Persistence::Postgres::PostgresPersistence
  persist = CRE::Persistence::Postgres::PostgresPersistence.new(PostgresSpec.database_url, lock_patience)
  persist.migrate!
  persist.db.exec("TRUNCATE credentials, credential_versions, rotations CASCADE")
  {"audit_events", "audit_batches"}.each do |table|
    persist.db.exec("ALTER TABLE #{table} DISABLE TRIGGER USER")
    persist.db.exec("DELETE FROM #{table}")
    persist.db.exec("ALTER TABLE #{table} ENABLE TRIGGER USER")
  end
  persist
end

private def env_credential(persist, path : String) : CRE::Domain::Credential
  credential = CRE::Domain::Credential.new(
    id: UUID.random, external_id: "#{path}::K",
    kind: CRE::Domain::CredentialKind::EnvFile,
    name: "K", tags: {"path" => path, "key" => "K"},
  )
  persist.credentials.insert(credential)
  credential
end

private def rotate(persist, credential : CRE::Domain::Credential, rotator : CRE::Rotators::Rotator = CRE::Rotators::EnvFileRotator.new, envelope : CRE::Crypto::Envelope? = nil) : CRE::Persistence::RotationState
  bus = CRE::Engine::EventBus.new
  bus.run
  CRE::Engine::RotationOrchestrator.new(bus, persist, envelope).run(credential, rotator)
ensure
  bus.try(&.stop)
end

private def rotate_login(persist, credential : CRE::Domain::Credential) : CRE::Persistence::RotationState
  rotate(persist, credential, CRE::Rotators::VaultDynamicRotator.new(CRE::Vault::Client.new(addr: FakeVault::ADDRESS, token: "t")), envelope)
end

private def close_abandoned_rotations(persist) : Nil
  bus = CRE::Engine::EventBus.new
  bus.run
  CRE::Engine::RotationOrchestrator.new(bus, persist).close_abandoned_rotations
ensure
  bus.try(&.stop)
end

private def begin_with(other : DB::Connection, sql : String, id : UUID) : Nil
  other.exec("BEGIN")
  other.exec("SET LOCAL idle_in_transaction_session_timeout = #{DaemonSpec::PATIENCE.total_milliseconds.to_i}")
  other.exec(sql, id.to_s)
end

private def while_another_session_runs(sql : String, id : UUID, & : ->) : Nil
  DB.connect(PostgresSpec.database_url) do |other|
    begin_with(other, sql, id)
    yield
    other.exec("COMMIT")
  end
end

private def drop_connections : Nil
  DB.connect(PostgresSpec.database_url, &.exec("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid()"))
end

private def envelope : CRE::Crypto::Envelope
  ENV["TEST_KEK_PG"] = "0" * 64
  CRE::Crypto::Envelope.new(CRE::Crypto::Kek::EnvKek.new("TEST_KEK_PG", version: 1))
ensure
  ENV.delete("TEST_KEK_PG")
end

private def rotation(credential : CRE::Domain::Credential, state : CRE::Persistence::RotationState, started_at : Time = Time.utc) : CRE::Persistence::RotationRecord
  CRE::Persistence::RotationRecord.new(
    id: UUID.random, credential_id: credential.id,
    rotator_kind: :env_file, state: state,
    started_at: started_at, completed_at: nil, failure_reason: nil,
  )
end

describe PostgresSpec do
  it "empties only a database that is there for tests" do
    PostgresSpec.test_database("postgres://cre_test:cre_test@127.0.0.1:47133/cre_test").should_not be_nil
    {nil, "", "sqlite:cre_test", "postgres://cre:secret@db.internal:5432/cre_prod"}.each do |url|
      PostgresSpec.test_database(url).should be_nil
    end
  end
end

describe CRE::Persistence::Postgres::PostgresPersistence do
  it "round-trips a credential through PG" do
    persist = fresh_persistence

    c = CRE::Domain::Credential.new(
      id: UUID.random,
      external_id: "pg-1",
      kind: CRE::Domain::CredentialKind::AwsSecretsmgr,
      name: "pg-test",
      tags: {"env" => "prod", "team" => "platform"} of String => String,
    )
    persist.credentials.insert(c)
    found = persist.credentials.find(c.id).not_nil!
    found.name.should eq "pg-test"
    found.tag("env").should eq "prod"
    found.tag("team").should eq "platform"
  ensure
    persist.try(&.close)
  end

  it "takes the seed statements of the configuration guide, and each one can be rotated" do
    persist = fresh_persistence
    SeedExamples::STATEMENTS.each { |sql| persist.db.exec(sql) }
    SeedExamples.should_be_rotatable(persist)
  ensure
    persist.try(&.close)
  end

  it "fills in the id and the times that a seed statement leaves out" do
    persist = fresh_persistence
    persist.db.exec("INSERT INTO credentials (external_id, kind, name, tags) VALUES ('x', 'EnvFile', 'x', '{\"path\":\"/x\",\"key\":\"K\"}')")
    persist.credentials.all.map(&.name).should eq ["x"]
  ensure
    persist.try(&.close)
  end

  it "separates rows it cannot read from the ones it can" do
    persist = fresh_persistence
    unreadable = Array.new(3) { UUID.random.to_s }
    {
      "'#{unreadable[0]}', 'a', 'EnvFile', 'x', '{\"bytes\":32}', '2020-01-01'",
      "'#{unreadable[1]}', 'b', 'Nonsense', 'x', '{}', '2020-01-01'",
      "'#{unreadable[2]}', 'c', 'EnvFile', 'x', '{}', '-infinity'",
      "'#{UUID.random}', 'd', 'EnvFile', 'good', '{}', '2020-01-01'",
    }.each { |values| persist.db.exec("INSERT INTO credentials (id, external_id, kind, name, tags, created_at) VALUES (#{values})") }

    persist.credentials.all.map(&.name).should eq ["good"]
    persist.credentials.unreadable.map(&.id).should eq unreadable
  ensure
    persist.try(&.close)
  end

  describe "while_in_flight" do
    it "keeps everything that its block has done, or nothing of it" do
      persist = fresh_persistence
      before = env_credential(persist, "/nonexistent/.env")
      open = rotation(before, :generating)
      persist.rotations.insert(open)
      change = ->(repos : CRE::Persistence::Repos) do
        repos.rotations.update_state(open.id, :committing)
        repos.credentials.update(before.copy_with(name: "after"))
      end
      found = -> { {persist.rotations.in_flight.first.state.to_s, persist.credentials.all.first.name} }

      expect_raises(Exception, "no room") do
        persist.while_in_flight(open.id) do |repos|
          change.call(repos)
          raise "no room"
        end
      end
      found.call.should eq({"Generating", "K"})

      persist.while_in_flight(open.id) { |repos| change.call(repos) }.should be_true
      found.call.should eq({"Committing", "after"})
    ensure
      persist.try(&.close)
    end

    it "does not run its block for a rotation that has ended, or that there is not" do
      persist = fresh_persistence
      ended = rotation(env_credential(persist, "/nonexistent/.env"), :inconsistent)
      persist.rotations.insert(ended)

      {ended.id, UUID.random}.each do |id|
        persist.while_in_flight(id) { |_repos| fail("nothing may happen for it any more") }.should be_false
      end
    ensure
      persist.try(&.close)
    end

    it "does not run its block when the rotation ends while it is waiting for its turn" do
      persist = fresh_persistence
      open = rotation(env_credential(persist, "/nonexistent/.env"), :generating)
      persist.rotations.insert(open)
      runs = 0
      held = Channel(Bool).new
      DB.connect(PostgresSpec.database_url) do |other|
        other.exec("BEGIN")
        other.exec("UPDATE rotations SET state = 'Inconsistent' WHERE id = $1::uuid", open.id.to_s)
        spawn { held.send(persist.while_in_flight(open.id) { |_repos| runs += 1 }) }
        DaemonSpec.wait_until { persist.db.query_one("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'", as: Int64) == 1 }
        other.exec("COMMIT")
      end

      held.receive.should be_false
      runs.should eq 0
    ensure
      persist.try(&.close)
    end

    it "lets nobody end the rotation while its block runs, nor edit the credential that it is about to change" do
      persist = fresh_persistence
      credential = env_credential(persist, "/nonexistent/.env")
      open = rotation(credential, :generating)
      persist.rotations.insert(open)
      DB.connect(PostgresSpec.database_url) do |other|
        other.exec("SET lock_timeout = '50ms'")
        edits = {
          {"UPDATE rotations SET state = 'Inconsistent' WHERE id = $1::uuid", open.id.to_s},
          {EDIT_CREDENTIAL, credential.id.to_s},
        }

        persist.while_in_flight(open.id) do |repos|
          repos.credentials.find_to_change(credential.id).try(&.name).should eq "K"
          edits.each { |sql, id| expect_raises(PQ::PQError, "lock timeout") { other.exec(sql, id) } }
        end.should be_true

        edits.each { |sql, id| other.exec(sql, id).rows_affected.should eq 1 }
      end
    ensure
      persist.try(&.close)
    end

    it "gives up when another session keeps the rotation or its credential locked" do
      persist = fresh_persistence(ALMOST_NO_TIME)
      credential = env_credential(persist, "/nonexistent/.env")
      open = rotation(credential, :generating)
      persist.rotations.insert(open)

      while_another_session_runs(LOCK_ROTATION, open.id) do
        expect_raises(DB::Error, SOMEBODY_ELSE) { persist.while_in_flight(open.id) { |_repos| fail("nobody may touch it now") } }
      end
      while_another_session_runs(EDIT_CREDENTIAL, credential.id) do
        expect_raises(DB::Error, SOMEBODY_ELSE) { persist.while_in_flight(open.id, &.credentials.find_to_change(credential.id)) }
        persist.while_in_flight(open.id) { |repos| repos.credentials.find(credential.id).try(&.name).should eq "K" }.should be_true
      end
    ensure
      persist.try(&.close)
    end

    it "passes over a rotation that another session has locked when it is not to wait" do
      persist = fresh_persistence
      open = rotation(env_credential(persist, "/nonexistent/.env"), :generating)
      persist.rotations.insert(open)
      runs = 0

      while_another_session_runs(LOCK_ROTATION, open.id) do
        persist.while_in_flight(open.id, wait: false) { |_repos| runs += 1 }.should be_false
      end
      persist.while_in_flight(open.id, wait: false) { |_repos| runs += 1 }.should be_true

      runs.should eq 1
    ensure
      persist.try(&.close)
    end

    it "runs its block after the server has dropped the connection" do
      persist = fresh_persistence
      open = rotation(env_credential(persist, "/nonexistent/.env"), :generating)
      persist.rotations.insert(open)
      drop_connections
      runs = 0

      persist.while_in_flight(open.id) { |_repos| runs += 1 }.should be_true

      runs.should eq 1
    ensure
      persist.try(&.close)
    end

    it "keeps a rotation from changing anything after another process has taken over" do
      WebMock.reset
      persist = fresh_persistence
      login = File.tempfile("cre_pg_login_", &.<<("old login"))
      vault = FakeVault.new
      credential = FakeVault.credential({"current_lease_id" => "in-use", "deliver_to" => login.path})
      persist.credentials.insert(credential)
      vault.on_revoke = ->(_lease_id : String) do
        vault.on_revoke = ->(_lease : String) { }
        persist.db.exec("UPDATE rotations SET started_at = now() - interval '1 hour'")
        rotate_login(persist, credential).completed?.should be_true
        nil
      end

      rotate_login(persist, credential).inconsistent?.should be_true

      now = persist.credentials.find(credential.id).not_nil!
      now.tag("current_lease_id").should eq vault.lease(2)
      now.pending_version_id.should be_nil
      (["in-use"] + vault.issued - vault.revoked).should eq [vault.lease(2)]
      current = persist.versions.find(now.current_version_id.not_nil!).not_nil!
      String.new(CRE::Engine::SecretStore.new(persist.versions, envelope).open(credential, current)).should eq File.read(login.path)
      persist.db.query_all("SELECT state FROM rotations ORDER BY started_at", as: String).should eq ["Inconsistent", "Completed"]
    ensure
      persist.try(&.close)
      login.try(&.delete)
    end
  end

  it "stores and retrieves binary credential versions" do
    persist = fresh_persistence

    cred = CRE::Domain::Credential.new(
      id: UUID.random, external_id: "pg-bin",
      kind: CRE::Domain::CredentialKind::EnvFile,
      name: "n", tags: {} of String => String,
    )
    persist.credentials.insert(cred)

    bytes = Bytes.new(64, &.to_u8)
    v = CRE::Domain::CredentialVersion.new(
      id: UUID.random, credential_id: cred.id,
      ciphertext: bytes, dek_wrapped: Bytes[0xde, 0xad, 0xbe, 0xef],
      kek_version: 7, algorithm_id: 1_i16,
      metadata: {"version_id" => "abc"},
    )
    persist.versions.insert(v)
    found = persist.versions.find(v.id).not_nil!
    found.ciphertext.should eq bytes
    found.dek_wrapped.should eq Bytes[0xde, 0xad, 0xbe, 0xef]
    found.kek_version.should eq 7
    found.metadata["version_id"].should eq "abc"
  ensure
    persist.try(&.close)
  end

  it "audit_events trigger refuses UPDATE" do
    persist = fresh_persistence

    entry = CRE::Persistence::AuditEntry.new(
      seq: 0_i64, event_id: UUID.random, occurred_at: Time.utc,
      event_type: "test", actor: "system", target_id: nil,
      payload: %({"k":"v"}),
      prev_hash: Bytes.new(32, 0_u8),
      content_hash: Bytes.new(32, 0xaa_u8),
      hmac: Bytes.new(32, 0xbb_u8),
      hmac_key_version: 1,
    )
    persist.audit.append(entry)

    expect_raises(Exception, /append-only/) do
      persist.db.exec("UPDATE audit_events SET event_type = 'forged' WHERE seq = 1")
    end
  ensure
    persist.try(&.close)
  end

  it "refuses to change or delete a sealed batch" do
    persist = fresh_persistence
    CRE::Audit::AuditLog.new(persist, SEED).append("e", "s", nil, {"k" => "v"})
    CRE::Audit::BatchSealer.new(persist, CRE::Audit::Signing::Ed25519Signer.new(Bytes.new(32, 3_u8))).seal_pending

    {"UPDATE audit_batches SET end_seq = 9", "DELETE FROM audit_batches", "TRUNCATE audit_batches"}.each do |sql|
      expect_raises(PQ::PQError, "audit_batches is append-only") { persist.db.exec(sql) }
    end
    persist.audit.all_batches.size.should eq 1
  ensure
    persist.try(&.close)
  end

  it "returns the last entries about one credential, newest first" do
    persist = fresh_persistence
    log = CRE::Audit::AuditLog.new(persist, SEED)
    id = UUID.random
    4.times { |i| log.append("event.#{i + 1}", "s", id, {"k" => "v"}) }
    3.times { log.append("other", "s", UUID.random, {"k" => "v"}) }

    persist.audit.for_target(id, 3).map(&.event_type).should eq ["event.4", "event.3", "event.2"]
  ensure
    persist.try(&.close)
  end

  it "returns the last entries of one type, newest first" do
    persist = fresh_persistence
    log = CRE::Audit::AuditLog.new(persist, SEED)
    4.times do |i|
      log.append("alert.raised", "s", nil, {"message" => "alert #{i + 1}"})
      log.append("other", "s", nil, {"k" => "v"})
    end

    messages = persist.audit.of_type("alert.raised", 3).map { |entry| JSON.parse(entry.payload)["payload"]["message"] }
    messages.should eq ["alert 4", "alert 3", "alert 2"]
  ensure
    persist.try(&.close)
  end

  describe "rotations" do
    it "rotates the same credential again after a completed rotation" do
      persist = fresh_persistence
      env_file = File.tempfile("cre_pg_rotation_", &.<<("K=original\n"))
      credential = env_credential(persist, env_file.path)

      2.times { rotate(persist, credential).completed?.should be_true }
      persist.rotations.in_flight.should be_empty
    ensure
      persist.try(&.close)
      env_file.try(&.delete)
    end

    it "rotates a credential again after a failed attempt" do
      persist = fresh_persistence
      directory = File.tempname("cre_pg_rotation_")
      credential = env_credential(persist, File.join(directory, ".env"))
      rotate(persist, credential).failed?.should be_true

      Dir.mkdir(directory)
      rotate(persist, credential).completed?.should be_true
    ensure
      persist.try(&.close)
      FileUtils.rm_rf(directory) if directory
    end

    it "rotates a credential again whose rotation was cut off by a crash" do
      persist = fresh_persistence
      env_file = File.tempfile("cre_pg_rotation_", &.<<("K=original\n"))
      credential = env_credential(persist, env_file.path)
      persist.rotations.insert(rotation(credential, :verifying, Time.utc - 1.hour))

      rotate(persist, credential).completed?.should be_true
      persist.rotations.in_flight.should be_empty

      persist.rotations.insert(rotation(credential, :verifying, Time.utc - 1.minute))
      expect_raises(CRE::Engine::RotationInFlight, credential.id.to_s) { rotate(persist, credential) }
    ensure
      persist.try(&.close)
      env_file.try(&.delete)
    end

    it "closes one that was cut off without waiting for somebody who is editing its credential" do
      persist = fresh_persistence(ALMOST_NO_TIME)
      credential = env_credential(persist, "/nonexistent/.env")
      persist.rotations.insert(rotation(credential, :verifying, Time.utc - 1.hour))

      while_another_session_runs(EDIT_CREDENTIAL, credential.id) do
        close_abandoned_rotations(persist)
        persist.rotations.in_flight.should be_empty
      end
    ensure
      persist.try(&.close)
    end

    it "says which one it cannot close because another session has it locked, and closes the others" do
      persist = fresh_persistence(ALMOST_NO_TIME)
      locked, other = {"/nonexistent/a", "/nonexistent/b"}.map do |path|
        rotation(env_credential(persist, path), :verifying, Time.utc - 1.hour).tap { |record| persist.rotations.insert(record) }
      end

      while_another_session_runs(LOCK_ROTATION, locked.id) do
        Log.capture("cre.rotator") { close_abandoned_rotations(persist) }.check(:warn, /#{locked.id} of credential #{locked.credential_id}.*another session has locked its row/)
        persist.rotations.in_flight.map(&.id).should eq [locked.id]
        persist.rotations.unrecorded.map(&.id).should eq [other.id]
      end

      close_abandoned_rotations(persist)
      persist.rotations.in_flight.should be_empty
    ensure
      persist.try(&.close)
    end

    it "ends one in order when somebody keeps its credential locked, and withdraws the new login" do
      WebMock.reset
      persist = fresh_persistence(ALMOST_NO_TIME)
      vault = FakeVault.new
      credential = FakeVault.credential({"current_lease_id" => "in-use"})
      persist.credentials.insert(credential)

      while_another_session_runs(EDIT_CREDENTIAL, credential.id) do
        rotate_login(persist, credential).failed?.should be_true

        vault.revoked.should eq [vault.lease(1)]
        state, reason = persist.db.query_one("SELECT state, failure_reason FROM rotations", as: {String, String})
        state.should eq "Failed"
        reason.should contain SOMEBODY_ELSE
      end

      rotate_login(persist, credential).completed?.should be_true
      persist.credentials.find(credential.id).not_nil!.name.should eq "edited"
    ensure
      persist.try(&.close)
    end

    it "starts none while somebody is deleting its credential and does not commit" do
      WebMock.reset
      persist = fresh_persistence(ALMOST_NO_TIME)
      vault = FakeVault.new
      credential = FakeVault.credential({"current_lease_id" => "in-use"})
      persist.credentials.insert(credential)

      while_another_session_runs(DELETE_CREDENTIAL, credential.id) do
        expect_raises(DB::Error, SOMEBODY_ELSE) { rotate_login(persist, credential) }

        persist.rotations.in_flight.should be_empty
        vault.issued.should be_empty
      end
    ensure
      persist.try(&.close)
    end

    it "goes on with one after the server has dropped the connection" do
      WebMock.reset
      persist = fresh_persistence
      vault = FakeVault.new
      credential = FakeVault.credential
      persist.credentials.insert(credential)
      vault.on_issue = -> { drop_connections }

      rotate_login(persist, credential).completed?.should be_true
    ensure
      persist.try(&.close)
    end

    it "gives up one whose own row somebody keeps locked, and withdraws the new login" do
      WebMock.reset
      persist = fresh_persistence(ALMOST_NO_TIME)
      vault = FakeVault.new
      credential = FakeVault.credential({"current_lease_id" => "in-use"})
      persist.credentials.insert(credential)
      DB.connect(PostgresSpec.database_url) do |other|
        vault.on_issue = -> { begin_with(other, LOCK_ROTATION, persist.rotations.in_flight.first.id) }

        rotate_login(persist, credential).failed?.should be_true

        vault.revoked.should eq [vault.lease(1)]
        other.exec("COMMIT")
      end
    ensure
      persist.try(&.close)
    end

    it "does not wait for ever either when somebody locks the credential in the middle of the last step" do
      WebMock.reset
      persist = fresh_persistence(ALMOST_NO_TIME)
      vault = FakeVault.new
      credential = FakeVault.credential({"current_lease_id" => "in-use"})
      persist.credentials.insert(credential)
      DB.connect(PostgresSpec.database_url) do |other|
        vault.on_revoke = ->(_lease_id : String) { begin_with(other, EDIT_CREDENTIAL, credential.id) }

        rotate_login(persist, credential).inconsistent?.should be_true

        other.exec("COMMIT")
      end
      now = persist.credentials.find(credential.id).not_nil!
      now.tag("current_lease_id").should eq "in-use,#{vault.lease(1)}"
      now.pending_version_id.should eq persist.versions.for_credential(credential.id).first.id
    ensure
      persist.try(&.close)
    end

    it "keeps the channels of one, before it has ended and afterwards" do
      persist = fresh_persistence
      channels = CRE::Policy::Channel.values
      told = {[] of CRE::Policy::Channel, [channels.last], channels}.to_h do |names|
        open = rotation(env_credential(persist, "/nonexistent/#{names.size}"), :generating).copy_with(channels: names)
        persist.rotations.insert(open)
        {open.id, names}
      end

      persist.rotations.in_flight.to_h { |record| {record.id, record.channels} }.should eq told
      told.each_key { |id| persist.rotations.update_state(id, :failed) }
      persist.rotations.unrecorded.to_h { |record| {record.id, record.channels} }.should eq told
    ensure
      persist.try(&.close)
    end

    it "refuses a second rotation of a credential while one is in flight" do
      persist = fresh_persistence
      credential = env_credential(persist, "/nonexistent/.env")
      CRE::Persistence::TERMINAL_STATES.each { |state| persist.rotations.insert(rotation(credential, state)) }
      persist.rotations.in_flight.should be_empty

      first = rotation(credential, :generating)
      persist.rotations.insert(first).should be_true
      persist.rotations.insert(rotation(credential, :applying)).should be_false
      persist.rotations.in_flight.map(&.id).should eq [first.id]
      persist.rotations.update_state(first.id, :failed)
      persist.rotations.insert(rotation(credential, :generating)).should be_true
    ensure
      persist.try(&.close)
    end

    it "changes one until it has ended, and says so when it has" do
      persist = fresh_persistence
      open = rotation(env_credential(persist, "/nonexistent/.env"), :generating)
      persist.rotations.insert(open)

      persist.rotations.update_state(open.id, :applying).should be_true
      persist.rotations.update_state(open.id, :inconsistent, "interrupted").should be_true
      persist.rotations.update_state(open.id, :completed).should be_false
      persist.rotations.update_state(UUID.random, :completed).should be_false

      persist.db.query_one("SELECT state, failure_reason FROM rotations", as: {String, String}).should eq({"Inconsistent", "interrupted"})
    ensure
      persist.try(&.close)
    end

    it "lists one that has ended until it is marked as recorded" do
      persist = fresh_persistence
      credential = env_credential(persist, "/nonexistent/.env")
      ended, running = rotation(credential, :generating), rotation(credential, :generating)
      persist.rotations.insert(ended)
      persist.rotations.update_state(ended.id, :failed, "denied")
      persist.rotations.insert(running)
      persist.rotations.update_state(running.id, :applying)

      persist.rotations.unrecorded.map { |rotation| {rotation.id, rotation.failure_reason} }.should eq [{ended.id, "denied"}]
      persist.rotations.mark_recorded(ended.id)
      persist.rotations.unrecorded.should be_empty
    ensure
      persist.try(&.close)
    end

    it "neither lists nor marks one that has ended while somebody keeps it locked" do
      persist = fresh_persistence
      ended = rotation(env_credential(persist, "/nonexistent/.env"), :generating)
      persist.rotations.insert(ended)
      persist.rotations.update_state(ended.id, :failed, "denied")

      while_another_session_runs(LOCK_ROTATION, ended.id) do
        persist.rotations.unrecorded.should be_empty
        persist.rotations.mark_recorded(ended.id)
      end

      persist.rotations.unrecorded.map(&.id).should eq [ended.id]
    ensure
      persist.try(&.close)
    end

    it "counts the ones that were completed since a point in time" do
      persist = fresh_persistence
      credential = env_credential(persist, "/nonexistent/.env")
      {1.hour, 23.hours, 2.days}.each do |age|
        persist.rotations.insert(rotation(credential, :completed).copy_with(completed_at: Time.utc - age))
      end
      persist.rotations.insert(rotation(credential, :failed).copy_with(completed_at: Time.utc))

      persist.rotations.completed_since(Time.utc - 24.hours).should eq 2
    ensure
      persist.try(&.close)
    end

    it "starts one rotation when several processes ask for the same one at once" do
      persist = fresh_persistence
      credential = env_credential(persist, "/nonexistent/.env")
      others = Array.new(4) { CRE::Persistence::Postgres::PostgresPersistence.new(PostgresSpec.database_url) }
      started = Channel(Bool).new
      others.each { |other| spawn { started.send(other.rotations.insert(rotation(credential, :generating))) } }

      Array.new(others.size) { started.receive }.count(true).should eq 1
    ensure
      persist.try(&.close)
      others.try(&.each(&.close))
    end
  end

  describe "audit log" do
    it "verifies an untouched log" do
      persist = fresh_persistence
      log = CRE::Audit::AuditLog.new(persist, SEED)
      5.times { |i| log.append("rotation.failed", "system", UUID.random, {"rotation_id" => "r-#{i}", "reason" => %(quote " and\ttab)}) }

      log.verify_hash_chain.should be_true
      log.verify_hmac_ratchet(SEED).should be_true
    ensure
      persist.try(&.close)
    end

    it "keeps every entry linked when two writers append at the same time" do
      persist = fresh_persistence
      others = Array.new(2) { CRE::Persistence::Postgres::PostgresPersistence.new(PostgresSpec.database_url) }
      done = Channel(Exception?).new
      others.each_with_index do |other, writer|
        spawn do
          log = CRE::Audit::AuditLog.new(other, SEED, ratchet_every: 8)
          30.times { |i| log.append("e", "writer-#{writer}", nil, {"i" => i.to_s}) }
          done.send(nil)
        rescue ex
          done.send(ex)
        end
      end
      others.size.times { done.receive.should be_nil }

      persist.audit.count.should eq 60
      CRE::Audit::AuditLog.new(persist, SEED, ratchet_every: 8).verify_chain.should be_true
    ensure
      persist.try(&.close)
      others.try(&.each(&.close))
    end

    it "holds back events instead of dropping them while another session has the table locked" do
      persist = fresh_persistence
      bus = CRE::Engine::EventBus.new(block_send_timeout: Time::Span.zero)
      subscriber = CRE::Engine::Subscribers::AuditSubscriber.new(bus, CRE::Audit::AuditLog.new(persist, SEED), persist.rotations)
      subscriber.start
      bus.run
      DB.connect(PostgresSpec.database_url) do |other|
        other.exec("BEGIN")
        other.exec("LOCK TABLE audit_events IN ACCESS EXCLUSIVE MODE")
        400.times { bus.publish(CRE::Events::RotationCompleted.new(UUID.random, UUID.random)) }
        other.exec("COMMIT")
      end
      bus.publish(CRE::Events::ShutdownRequested.new)

      subscriber.await_drain(20.seconds).should be_true
      persist.audit.count.should eq 400
    ensure
      bus.try(&.stop)
      persist.try(&.close)
    end

    it "appends again after the server has dropped the connection" do
      persist = fresh_persistence
      log = CRE::Audit::AuditLog.new(persist, SEED)
      log.append("e", "s", nil, {"k" => "v"})
      drop_connections

      log.append("e", "s", nil, {"k" => "v"})

      persist.audit.count.should eq 2
      log.verify_chain.should be_true
    ensure
      persist.try(&.close)
    end

    it "verifies a log whose seq skips the value of a rolled-back insert" do
      persist = fresh_persistence
      log = CRE::Audit::AuditLog.new(persist, SEED)
      signer = CRE::Audit::Signing::Ed25519Signer.new(Bytes.new(32, 3_u8))
      log.append("e", "s", nil, {"k" => "v"})
      persist.db.query_one("SELECT nextval('audit_events_seq_seq')", as: Int64)
      log.append("e", "s", nil, {"k" => "v"})
      CRE::Audit::BatchSealer.new(persist, signer).seal_pending

      seqs = persist.audit.range(1_i64, persist.audit.latest_seq).map(&.seq)
      (seqs.last - seqs.first).should eq 2
      log.verify_chain.should be_true
      log.batch_problem([CRE::Audit::Signing::Ed25519Verifier.new(signer.public_key)]).should be_nil
    ensure
      persist.try(&.close)
    end

    it "verifies batches from before and after a change of the signing key" do
      persist = fresh_persistence
      log = CRE::Audit::AuditLog.new(persist, SEED)
      persist.audit.last_batch.should be_nil
      signers = {3_u8, 4_u8}.map { |fill| CRE::Audit::Signing::Ed25519Signer.new(Bytes.new(32, fill)) }
      signers.each do |signer|
        2.times do
          log.append("e", "s", nil, {"k" => "v"})
          CRE::Audit::BatchSealer.new(persist, signer).seal_pending
        end
      end

      persist.audit.all_batches.map(&.signing_key_version).should eq [1, 1, 2, 2]
      log.batch_problem(signers.map { |signer| CRE::Audit::Signing::Ed25519Verifier.new(signer.public_key) }.to_a).should be_nil
    ensure
      persist.try(&.close)
    end
  end
end
