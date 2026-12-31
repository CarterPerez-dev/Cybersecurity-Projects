# ===================
# ©AngelaMos | 2026
# postgres_roles_spec.cr
#
# Tests for the rights that config/postgres-grants.sql gives the daemon role
#
# Each test has an owner role and a daemon role of its own. The statements of
# the file run with the name of that daemon role in the place of cre.
#
# Tests:
#   The daemon role can rotate, write the audit log and seal a batch
#   It cannot change the log, disable the trigger or take over the table
#   The error for missing rights names the file, for an old schema cre migrate
#
# Connects to:
#   postgres-grants.sql - the statements under test
#   migrations.cr (postgres) - raises these errors
#   postgres.cr - creates the roles and the databases
# ===================

require "../../spec_helper"
require "../../support/postgres"
require "../../../src/cre/audit/audit_log"
require "../../../src/cre/audit/batch_sealer"
require "../../../src/cre/engine/rotation_orchestrator"
require "../../../src/cre/rotators/env_file"

private SEED = Bytes.new(32) { |i| (i + 1).to_u8 }

private def grant_daemon_rights(persist, role : String)
  statements = File.read("config/postgres-grants.sql").lines.reject(&.starts_with?("--")).join('\n')
  statements.gsub("TO cre;", "TO #{role};").split(';').map(&.strip).reject(&.empty?).each { |sql| persist.db.exec(sql) }
end

private def with_hardened_database(& : CRE::Persistence::Postgres::PostgresPersistence, CRE::Persistence::Postgres::PostgresPersistence ->)
  PostgresSpec.with_roles do |owner_role, daemon_role|
    PostgresSpec.with_database(owner: owner_role) do |uri|
      owner = PostgresSpec.connect(uri, owner_role)
      owner.migrate!
      grant_daemon_rights(owner, daemon_role)
      daemon = PostgresSpec.connect(uri, daemon_role)
      yield owner, daemon
    ensure
      owner.try(&.close)
      daemon.try(&.close)
    end
  end
end

describe "config/postgres-grants.sql" do
  it "gives the daemon role what a rotation, its audit trail and a sealed batch need" do
    with_hardened_database do |owner, daemon|
      env_file = File.tempfile("cre_pg_roles_", &.<<("K=original\n"))
      ENV["CRE_SPEC_ROLES_KEK"] = "0" * 64
      credential = CRE::Domain::Credential.new(
        id: UUID.random, external_id: "x", kind: :env_file, name: "K",
        tags: {"path" => env_file.path, "key" => "K"},
      )
      owner.credentials.insert(credential)

      daemon.migrate!
      envelope = CRE::Crypto::Envelope.new(CRE::Crypto::Kek::EnvKek.new("CRE_SPEC_ROLES_KEK", 1))
      bus = CRE::Engine::EventBus.new
      bus.run
      state = CRE::Engine::RotationOrchestrator.new(bus, daemon, envelope).run(credential, CRE::Rotators::EnvFileRotator.new)
      log = CRE::Audit::AuditLog.new(daemon, SEED)
      log.append("rotation.completed", "system", credential.id, {"rotation_id" => "r-1"})
      CRE::Audit::BatchSealer.new(daemon, CRE::Audit::Signing::Ed25519Signer.new(Bytes.new(32, 3_u8))).seal_pending

      state.completed?.should be_true
      log.verify_chain.should be_true
      daemon.audit.all_batches.size.should eq 1
    ensure
      bus.try(&.stop)
      env_file.try(&.delete)
      ENV.delete("CRE_SPEC_ROLES_KEK")
    end
  end

  it "leaves the daemon role no way to rewrite the audit log" do
    with_hardened_database do |_owner, daemon|
      CRE::Audit::AuditLog.new(daemon, SEED).append("e", "s", nil, {"k" => "v"})

      {
        "UPDATE audit_events SET actor = 'nobody'",
        "DELETE FROM audit_events",
        "TRUNCATE audit_events",
        "UPDATE audit_batches SET end_seq = 0",
        "ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update",
        "DROP TRIGGER audit_events_no_update ON audit_events",
        "CREATE OR REPLACE FUNCTION audit_no_modify() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$",
        "ALTER TABLE audit_events OWNER TO CURRENT_USER",
      }.each do |sql|
        expect_raises(PQ::PQError, /permission denied|must be owner/) { daemon.db.exec(sql) }
      end

      daemon.db.exec("GRANT ALL ON audit_events TO CURRENT_USER") rescue nil
      expect_raises(PQ::PQError, "permission denied") { daemon.db.exec("UPDATE audit_events SET actor = 'nobody'") }
    end
  end

  it "is named in the error for a role that has no rights yet, unlike in the one for an outdated schema" do
    PostgresSpec.with_roles do |owner_role, daemon_role|
      PostgresSpec.with_database(owner: owner_role) do |uri|
        owner = PostgresSpec.connect(uri, owner_role)
        daemon = PostgresSpec.connect(uri, daemon_role)

        outdated = expect_raises(CRE::Persistence::SchemaError, "cre migrate") { daemon.migrate! }
        owner.migrate!
        without_rights = expect_raises(CRE::Persistence::SchemaError, "config/postgres-grants.sql") { daemon.migrate! }

        outdated.message.to_s.should_not contain "config/postgres-grants.sql"
        without_rights.message.to_s.should_not contain "cre migrate"
      ensure
        owner.try(&.close)
        daemon.try(&.close)
      end
    end
  end
end
