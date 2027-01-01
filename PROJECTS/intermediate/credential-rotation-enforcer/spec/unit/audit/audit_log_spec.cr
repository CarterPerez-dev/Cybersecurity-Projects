# ===================
# ©AngelaMos | 2026
# audit_log_spec.cr
#
# Tests for the audit log, its hash chain and its HMAC ratchet
#
# fill_from_version_one writes entries as earlier versions did, without a format
# number and with a ratchet that starts over at version 1. Stored logs hold
# both, so verification has to go on accepting them.
#
# Tests:
#   Appended entries verify, and both audit tables refuse changes
#   A row that was changed, copied or removed breaks the chain, a gap does not
#   The ratchet carries on after a restart and after an insert that failed
#   A made-up key version does not hold up the next entry
#   Replaced seeds count in their order, and only for entries from before
#   Nobody else can write while an entry is being appended
#
# Connects to:
#   audit_log.cr - the code under test
#   batch_sealer.cr - seals the batches that must not change
#   other_writer.cr - tries to write in the middle of append
# ===================

require "log/spec"
require "../../spec_helper"
require "../../support/other_writer"
require "../../../src/cre/audit/audit_log"
require "../../../src/cre/audit/batch_sealer"
require "../../../src/cre/persistence/sqlite/sqlite_persistence"

private SEED          = Bytes.new(32) { |i| (i + 1).to_u8 }
private REPLACED_SEED = Bytes.new(32, 9_u8)

private def fresh_persistence
  persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
  persist.migrate!
  persist
end

private def log_for(persist, seed : Bytes = SEED, ratchet_every : Int32 = 4)
  CRE::Audit::AuditLog.new(persist, seed, 1, ratchet_every)
end

private def fill(log : CRE::Audit::AuditLog, count : Int32)
  count.times { |i| log.append("rotation.completed", "system", UUID.random, {"rotation_id" => "r-#{i + 1}"}) }
end

private def key_versions(persist) : Array(Int32)
  persist.audit.range(1_i64, persist.audit.latest_seq).map(&.hmac_key_version)
end

private def tamper(persist, sql : String, *args)
  persist.db.exec("DROP TRIGGER IF EXISTS audit_events_no_update")
  persist.db.exec("DROP TRIGGER IF EXISTS audit_events_no_delete")
  persist.db.exec(sql, *args)
end

private def fill_from_version_one(persist, seed : Bytes, count : Int32, ratchet_every : Int32 = 4)
  ratchet = CRE::Audit::HmacRatchet.new(seed, 1, ratchet_every)
  count.times do
    record = {event_type: "e", actor: "s", target_id: nil, payload: {"k" => "v"}}.to_json
    prev = persist.audit.latest_hash
    content_hash = CRE::Audit::HashChain.next_hash(prev, record.to_slice)
    hmac = ratchet.sign(content_hash)
    persist.audit.append(CRE::Persistence::AuditEntry.new(
      seq: 0_i64, event_id: UUID.random, occurred_at: Time.utc,
      event_type: "e", actor: "s", target_id: nil, payload: record,
      prev_hash: prev, content_hash: content_hash,
      hmac: hmac, hmac_key_version: ratchet.version,
    ))
  end
end

describe CRE::Audit::AuditLog do
  it "appends and reads back entries with valid hash chain" do
    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
    persist.migrate!
    log = CRE::Audit::AuditLog.new(persist, Bytes.new(32, 0_u8), 1, 1024)

    log.append("rotation.completed", "system", nil, {"x" => "y"})
    log.append("policy.violation", "system", nil, {"a" => "b"})

    persist.audit.latest_seq.should eq 2_i64
    log.verify_chain.should be_true
  ensure
    persist.try(&.close)
  end

  it "verify_chain detects when a row is tampered in DB directly" do
    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
    persist.migrate!
    log = CRE::Audit::AuditLog.new(persist, Bytes.new(32, 0_u8), 1, 1024)

    log.append("a", "s", nil, {"k" => "v"})
    log.append("b", "s", nil, {"k" => "v2"})

    persist.db.exec("DROP TRIGGER audit_events_no_update")
    persist.db.exec("UPDATE audit_events SET payload = ? WHERE seq = 2", %({"event_type":"b","actor":"s","target_id":null,"payload":{"k":"BAD"}}))

    log.verify_chain.should be_false
  ensure
    persist.try(&.close)
  end

  it "append-only triggers exist on audit_events (SQLite)" do
    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
    persist.migrate!
    triggers = persist.db.query_all(
      "SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='audit_events'",
      as: String,
    )
    triggers.should contain "audit_events_no_update"
    triggers.should contain "audit_events_no_delete"
  ensure
    persist.try(&.close)
  end

  {"audit_events" => "event_id = 'x'", "audit_batches" => "id = 'x'"}.each do |table, assignment|
    it "refuses to change or delete a row of #{table}" do
      persist = fresh_persistence
      fill(log_for(persist), 1)
      CRE::Audit::BatchSealer.new(persist, CRE::Audit::Signing::Ed25519Signer.new(Bytes.new(32, 3_u8))).seal_pending

      {"UPDATE #{table} SET #{assignment}", "DELETE FROM #{table}"}.each do |sql|
        expect_raises(SQLite3::Exception, "#{table} is append-only") { persist.db.using_connection(&.exec(sql)) }
      end
    ensure
      persist.try(&.close) rescue nil
    end
  end

  it "verify_chain returns true on empty log" do
    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
    persist.migrate!
    log = CRE::Audit::AuditLog.new(persist, Bytes.new(32, 0_u8), 1, 1024)
    log.verify_chain.should be_true
  ensure
    persist.try(&.close)
  end

  it "ratchets version after configured threshold" do
    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
    persist.migrate!
    log = CRE::Audit::AuditLog.new(persist, Bytes.new(32, 0_u8), 1, ratchet_every: 2)

    versions = Array.new(5) { |i| log.append("a", "s", nil, {"i" => i.to_s}).hmac_key_version }

    versions.should eq [1, 1, 2, 2, 3]
    log.verify_chain.should be_true
  ensure
    persist.try(&.close)
  end

  describe "hash chain" do
    it "detects a row overwritten with a copy of its neighbour" do
      persist = fresh_persistence
      log = log_for(persist)
      fill(log, 5)

      copied = "occurred_at, event_type, actor, target_id, payload, prev_hash, content_hash, hmac, hmac_key_version"
      tamper(persist, "UPDATE audit_events SET (#{copied}) = (SELECT #{copied} FROM audit_events WHERE seq = 4) WHERE seq = 3")

      log.verify_hash_chain.should be_false
    ensure
      persist.try(&.close)
    end

    it "detects a deleted row after the rows behind it are renumbered" do
      persist = fresh_persistence
      log = log_for(persist)
      fill(log, 5)

      tamper(persist, "DELETE FROM audit_events WHERE seq = 3")
      tamper(persist, "UPDATE audit_events SET seq = -(seq - 1) WHERE seq > 3")
      tamper(persist, "UPDATE audit_events SET seq = -seq WHERE seq < 0")
      persist.audit.latest_seq.should eq 4_i64

      log.verify_hash_chain.should be_false
    ensure
      persist.try(&.close)
    end

    it "accepts a gap in seq when every row still links to the one before it" do
      persist = fresh_persistence
      log = log_for(persist)
      signer = CRE::Audit::Signing::Ed25519Signer.new(Bytes.new(32, 3_u8))
      fill(log, 2)
      persist.db.exec("UPDATE sqlite_sequence SET seq = 30 WHERE name = 'audit_events'")
      fill(log, 2)
      CRE::Audit::BatchSealer.new(persist, signer).seal_pending

      persist.audit.latest_seq.should eq 32_i64
      log.verify_chain.should be_true
      log.batch_problem([CRE::Audit::Signing::Ed25519Verifier.new(signer.public_key)]).should be_nil
    ensure
      persist.try(&.close)
    end

    {
      "event_id"    => "00000000-0000-4000-8000-000000000000",
      "occurred_at" => "2020-01-01T00:00:00Z",
      "event_type"  => "rotation.failed",
      "actor"       => "nobody",
      "target_id"   => nil,
    }.each do |column, value|
      it "detects a rewritten #{column} column" do
        persist = fresh_persistence
        log = log_for(persist)
        fill(log, 3)
        log.verify_hash_chain.should be_true

        tamper(persist, "UPDATE audit_events SET #{column} = ? WHERE seq = 2", value)

        log.verify_hash_chain.should be_false
      ensure
        persist.try(&.close)
      end
    end

    it "checks event_type, actor and target_id of a record that has no format number" do
      persist = fresh_persistence
      fill_from_version_one(persist, SEED, 3)
      log = log_for(persist)
      log.verify_chain.should be_true

      tamper(persist, "UPDATE audit_events SET actor = 'nobody' WHERE seq = 2")
      log.verify_hash_chain.should be_false
    ensure
      persist.try(&.close)
    end
  end

  describe "HMAC ratchet" do
    {4, 5, 13}.each do |count|
      it "verifies #{count} entries when the key changes every 4" do
        persist = fresh_persistence
        log = log_for(persist)
        fill(log, count)
        log.verify_hmac_ratchet(SEED).should be_true
      ensure
        persist.try(&.close)
      end
    end

    it "carries on from the stored entries after a restart" do
      persist = fresh_persistence
      fill(log_for(persist), 5)
      fill(log_for(persist), 6)

      key_versions(persist).should eq [1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3]
      log_for(persist).verify_hmac_ratchet(SEED).should be_true
    ensure
      persist.try(&.close)
    end

    it "verifies a log in which a writer started over at version 1" do
      persist = fresh_persistence
      fill_from_version_one(persist, SEED, 5)
      fill_from_version_one(persist, SEED, 6)
      fill(log_for(persist), 3)

      key_versions(persist).should eq [1, 1, 1, 1, 2, 1, 1, 1, 1, 2, 2, 2, 2, 3]
      log_for(persist).verify_hmac_ratchet(SEED).should be_true
    ensure
      persist.try(&.close)
    end

    it "verifies across a seed change when the replaced seed is supplied" do
      persist = fresh_persistence
      fill(log_for(persist, REPLACED_SEED), 6)
      log = log_for(persist)
      fill(log, 6)

      log.verify_hmac_ratchet(SEED).should be_false
      log.verify_hmac_ratchet(REPLACED_SEED).should be_false
      log.verify_hmac_ratchet(SEED, [REPLACED_SEED]).should be_true
    ensure
      persist.try(&.close)
    end

    it "takes the replaced seeds in the order in which they were used, and in no other" do
      persist = fresh_persistence
      first, second = Bytes.new(32, 7_u8), Bytes.new(32, 8_u8)
      {first, second, SEED}.each { |seed| fill(log_for(persist, seed), 2) }

      log_for(persist).verify_hmac_ratchet(SEED, [first, second]).should be_true
      log_for(persist).verify_hmac_ratchet(SEED, [second, first]).should be_false
    ensure
      persist.try(&.close)
    end

    it "warns once when the seed is not the one the log was written with" do
      persist = fresh_persistence
      fill(log_for(persist, REPLACED_SEED), 2)

      logs = Log.capture("cre.audit") { fill(log_for(persist), 2) }

      logs.check(:warn, /HMAC key/)
      logs.empty
    ensure
      persist.try(&.close)
    end

    it "rejects entries signed with a replaced seed once the new one is in use" do
      persist = fresh_persistence
      fill(log_for(persist, REPLACED_SEED), 2)
      fill(log_for(persist), 2)
      fill_from_version_one(persist, REPLACED_SEED, 1)

      log_for(persist).verify_hmac_ratchet(SEED, [REPLACED_SEED]).should be_false
    ensure
      persist.try(&.close)
    end

    it "does not let the holder of a later key re-sign an earlier entry" do
      persist = fresh_persistence
      log = log_for(persist)
      fill(log, 10)
      third_key = (2..3).reduce(SEED) do |key, version|
        OpenSSL::Digest.new("SHA256").update(key).update("ratchet-v#{version}").final
      end
      newest = persist.audit.range(10_i64, 10_i64).first
      newest.hmac.should eq OpenSSL::HMAC.digest(:sha256, third_key, newest.content_hash)

      first = persist.audit.range(1_i64, 1_i64).first
      forged = OpenSSL::HMAC.digest(:sha256, third_key, first.content_hash)
      {1, 3}.each do |claimed|
        tamper(persist, "UPDATE audit_events SET hmac = ?, hmac_key_version = ? WHERE seq = 1", forged, claimed)
        log.verify_hmac_ratchet(SEED).should be_false
      end
    ensure
      persist.try(&.close)
    end

    it "detects a rewritten hmac_key_version column" do
      persist = fresh_persistence
      log = log_for(persist)
      fill(log, 3)

      tamper(persist, "UPDATE audit_events SET hmac_key_version = 7 WHERE seq = 2")

      log.verify_hmac_ratchet(SEED).should be_false
    ensure
      persist.try(&.close)
    end

    it "loses no time over a key version that a log of this length cannot have reached" do
      persist = fresh_persistence
      fill(log_for(persist), 2)
      newest = persist.audit.newest.not_nil!
      takes_most_of_a_minute = 50_000_000
      persist.audit.append(newest.copy_with(event_id: UUID.random, hmac_key_version: takes_most_of_a_minute))

      logs = Log.capture("cre.audit") do
        Time.measure { fill(log_for(persist), 1) }.should be < 5.seconds
      end

      logs.check(:warn, /HMAC key/)
      key_versions(persist).should eq [1, 1, takes_most_of_a_minute, 1]
    ensure
      persist.try(&.close)
    end

    it "carries on with a key for every entry, however many keys that were" do
      persist = fresh_persistence
      2.times { fill(log_for(persist, ratchet_every: 1), 20) }

      key_versions(persist).should eq (1..40).to_a
      log_for(persist, ratchet_every: 1).verify_hmac_ratchet(SEED).should be_true
    ensure
      persist.try(&.close)
    end

    it "stays in step with the stored entries when an insert is refused" do
      persist = fresh_persistence
      log = log_for(persist)
      fill(log, 2)
      persist.db.exec("CREATE TRIGGER disk_full BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'disk full'); END")
      expect_raises(Exception, "disk full") { fill(log, 1) }
      persist.db.exec("DROP TRIGGER disk_full")
      fill(log, 3)

      key_versions(persist).should eq [1, 1, 1, 1, 2]
      log.verify_chain.should be_true
    ensure
      persist.try(&.close)
    end
  end

  it "keeps other writers out of the database while an entry is appended" do
    path = File.tempname("cre_audit_lock_", ".db")
    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(path)
    persist.migrate!

    other = OtherWriter.new(path)
    log_for(persist).append("rotation.completed", "system", nil, {"rotation_id" => other})

    other.error.should eq "database is locked"
    persist.audit.count.should eq 1
  ensure
    persist.try(&.close)
    File.delete?(path) if path
  end
end
