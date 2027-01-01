# ===================
# ©AngelaMos | 2026
# postgres_persistence_spec.cr
#
# Tests for the Postgres adapter, with rotations and the audit log on it
#
# These tests share the database in DATABASE_URL and empty it before each one.
#
# Tests:
#   Only a database whose name ends in _test counts as one for tests
#   Credentials, versions and the seeds of CONFIGURATION.md can be stored
#   Rows that cannot be read are listed apart from the others
#   The audit tables refuse changes, and lists of entries begin with the newest
#   A credential has one open rotation, however many processes ask for one
#   The log survives two writers, a locked table and a lost connection
#
# Connects to:
#   postgres_persistence.cr - the adapter under test
#   postgres.cr, seed_examples.cr (support) - the test database, the seeds
# ===================

require "file_utils"
require "../../spec_helper"
require "../../support/postgres"
require "../../support/seed_examples"
require "../../../src/cre/audit/audit_log"
require "../../../src/cre/audit/batch_sealer"
require "../../../src/cre/engine/rotation_orchestrator"
require "../../../src/cre/engine/subscribers/audit_subscriber"
require "../../../src/cre/rotators/env_file"

private SEED = Bytes.new(32) { |i| (i + 1).to_u8 }

private def fresh_persistence : CRE::Persistence::Postgres::PostgresPersistence
  persist = CRE::Persistence::Postgres::PostgresPersistence.new(PostgresSpec.database_url)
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

private def rotate(persist, credential : CRE::Domain::Credential) : CRE::Persistence::RotationState
  bus = CRE::Engine::EventBus.new
  bus.run
  CRE::Engine::RotationOrchestrator.new(bus, persist).run(credential, CRE::Rotators::EnvFileRotator.new)
ensure
  bus.try(&.stop)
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
      bus = CRE::Engine::EventBus.new(block_send_timeout: 5.milliseconds)
      subscriber = CRE::Engine::Subscribers::AuditSubscriber.new(bus, CRE::Audit::AuditLog.new(persist, SEED))
      subscriber.start
      bus.run
      DB.connect(PostgresSpec.database_url) do |other|
        other.exec("BEGIN")
        other.exec("LOCK TABLE audit_events IN ACCESS EXCLUSIVE MODE")
        400.times { bus.publish(CRE::Events::RotationCompleted.new(UUID.random, UUID.random)) }
        sleep 0.2.seconds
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
      DB.connect(PostgresSpec.database_url) do |admin|
        admin.exec("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid()")
      end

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
