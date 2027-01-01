# ===================
# ©AngelaMos | 2026
# postgres_migrations_spec.cr
#
# Tests for the upgrade of a Postgres database that is already in use
#
# EVENTS has one record of every type that earlier versions wrote. They stored
# it as jsonb, which does not keep the text that was hashed. So AWKWARD has to
# hold every kind of character that JSON encoders write in different ways.
#
# Tests:
#   Only a database with the tables of cre counts as set up
#   Records stored as jsonb verify after the upgrade, odd ones are left alone
#   A completed rotation no longer counts as in flight
#   Rotations stay when the columns and tables go that nothing reads
#   A step that fails part way is undone and can run again
#   Several processes that start at once run each step only once
#
# Connects to:
#   migrations.cr (postgres) - the steps under test
#   audit_log.cr - verifies the upgraded log
#   postgres.cr - creates a database for each test, as an earlier version would
# ===================

require "../../spec_helper"
require "../../support/postgres"
require "../../../src/cre/audit/audit_log"

private alias Migrations = CRE::Persistence::Postgres::Migrations

private SEED = Bytes.new(32) { |i| (i + 1).to_u8 }

private AWKWARD = "quote \" backslash \\ slash / newline \n return \r tab \t bell \u0007 delete \u007f accent \u00e9 han \u6f22"

private EVENTS = {
  "rotation.completed"      => {"rotation_id" => "r-1"},
  "rotation.failed"         => {"rotation_id" => "r-1", "reason" => AWKWARD},
  "rotation.step.completed" => {"rotation_id" => "r-1", "step" => "apply"},
  "rotation.step.failed"    => {"rotation_id" => "r-1", "step" => "verify", "error" => AWKWARD},
  "policy.violation"        => {"policy_name" => AWKWARD, "reason" => AWKWARD},
  "drift.detected"          => {"expected_hash" => "aa", "actual_hash" => "bb"},
  "credential.discovered"   => {} of String => String,
  "alert.raised"            => {"severity" => "Critical", "message" => AWKWARD},
  "audit.batch.sealed"      => {"start_seq" => "1", "end_seq" => "9", "signing_key_version" => "1"},
}

private def insert_as_jsonb(persist, event_type : String, payload : Hash)
  ratchet = CRE::Audit::HmacRatchet.new(SEED, 1, CRE::Audit::AuditLog::RATCHET_EVERY)
  target = UUID.random
  record = {event_type: event_type, actor: "system", target_id: target.to_s, payload: payload}.to_json
  prev = persist.audit.latest_hash
  content_hash = CRE::Audit::HashChain.next_hash(prev, record.to_slice)
  persist.db.exec(
    "INSERT INTO audit_events (event_type, actor, target_id, payload, prev_hash, content_hash, hmac, hmac_key_version) VALUES ($1, $2, $3::uuid, $4::jsonb, $5, $6, $7, 1)",
    event_type, "system", target.to_s, record, prev, content_hash, ratchet.sign(content_hash),
  )
end

describe Migrations do
  it "tells a database that cre has set up from any other" do
    PostgresSpec.with_database do |uri|
      persist = PostgresSpec.connect(uri)
      persist.db.exec("CREATE TABLE notes (text TEXT)")
      persist.migrated?.should be_false
      persist.migrate!
      persist.migrated?.should be_true
    ensure
      persist.try(&.close)
    end
  end

  it "restores the hashed text of records that were stored as jsonb" do
    PostgresSpec.with_database do |uri|
      persist = PostgresSpec.connect(uri)
      PostgresSpec.migrate_to(persist, 3)
      EVENTS.each { |event_type, payload| insert_as_jsonb(persist, event_type, payload) }
      log = CRE::Audit::AuditLog.new(persist, SEED)
      log.verify_hash_chain.should be_false

      persist.migrate!
      log.append("rotation.completed", "system", UUID.random, {"rotation_id" => "r-2"})

      persist.audit.count.should eq EVENTS.size + 1
      log.verify_chain.should be_true
    ensure
      persist.try(&.close)
    end
  end

  it "keeps a jsonb record that is not in the shape of an audit record" do
    PostgresSpec.with_database do |uri|
      persist = PostgresSpec.connect(uri)
      PostgresSpec.migrate_to(persist, 3)
      persist.db.exec("INSERT INTO audit_events (event_type, actor, payload, prev_hash, content_hash, hmac, hmac_key_version) VALUES ('e', 's', '[1]', ''::bytea, ''::bytea, ''::bytea, 1)")

      persist.migrate!

      persist.audit.newest.not_nil!.payload.should eq "[1]"
    ensure
      persist.try(&.close)
    end
  end

  it "lets a finished rotation of an existing database stop counting as in flight" do
    PostgresSpec.with_database do |uri|
      persist = PostgresSpec.connect(uri)
      PostgresSpec.migrate_to(persist, 3)
      credential_id = UUID.random.to_s
      persist.db.exec("INSERT INTO credentials (id, external_id, kind, name) VALUES ($1::uuid, 'x', 'EnvFile', 'x')", credential_id)
      persist.db.exec("INSERT INTO rotations (credential_id, rotator_kind, state) VALUES ($1::uuid, 'EnvFile', 'Completed')", credential_id)

      persist.migrate!

      persist.rotations.in_flight.should be_empty
      persist.db.exec("INSERT INTO rotations (credential_id, rotator_kind, state) VALUES ($1::uuid, 'EnvFile', 'Generating')", credential_id)
      persist.rotations.in_flight.size.should eq 1
    ensure
      persist.try(&.close)
    end
  end

  it "keeps the rotations of an earlier version, and nothing that cre does not read" do
    PostgresSpec.with_database do |uri|
      persist = PostgresSpec.connect(uri)
      PostgresSpec.migrate_to(persist, 6)
      credential_id = UUID.random.to_s
      persist.db.exec("INSERT INTO credentials (id, external_id, kind, name) VALUES ($1::uuid, 'x', 'EnvFile', 'x')", credential_id)
      persist.db.exec("INSERT INTO rotations (credential_id, rotator_kind, state, failure_reason) VALUES ($1::uuid, 'EnvFile', 'Failed', 'denied')", credential_id)

      persist.migrate!

      persist.db.query_all("SELECT credential_id::text, state, failure_reason FROM rotations", as: {String, String, String}).should eq [{credential_id, "Failed", "denied"}]
      columns = persist.db.query_all("SELECT column_name::text FROM information_schema.columns WHERE table_name = 'rotations'", as: String)
      columns.should_not contain "step_outcomes"
      persist.rotations.unrecorded.should be_empty
      persist.db.query_one("SELECT to_regclass('kek_versions') IS NULL", as: Bool).should be_true
    ensure
      persist.try(&.close)
    end
  end

  it "runs every step once when several processes start at the same moment" do
    PostgresSpec.with_database do |uri|
      processes = Array.new(4) { PostgresSpec.connect(uri) }
      ended = Channel(Exception?).new
      processes.each do |persist|
        spawn do
          persist.migrate!
          ended.send(nil)
        rescue ex
          ended.send(ex)
        end
      end

      processes.size.times { ended.receive.should be_nil }
      processes.first.db.query_all("SELECT version FROM schema_migrations ORDER BY version", as: Int32).should eq Migrations::MIGRATIONS.map(&.version)
    ensure
      processes.try(&.each(&.close))
    end
  end

  it "undoes a step that fails part way, so the next start can run it again" do
    PostgresSpec.with_database do |uri|
      persist = PostgresSpec.connect(uri)
      PostgresSpec.migrate_to(persist, 4)
      persist.db.exec("CREATE FUNCTION no_ddl() RETURNS event_trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'not now'; END $$")
      persist.db.exec("CREATE EVENT TRIGGER no_alter ON ddl_command_end WHEN TAG IN ('ALTER TABLE') EXECUTE FUNCTION no_ddl()")
      expect_raises(PQ::PQError, "not now") { persist.migrate! }
      persist.db.exec("DROP EVENT TRIGGER no_alter")

      persist.migrate!

      log = CRE::Audit::AuditLog.new(persist, SEED)
      log.append("e", "s", nil, {"k" => "v"})
      log.verify_chain.should be_true
    ensure
      persist.try(&.close)
    end
  end
end
