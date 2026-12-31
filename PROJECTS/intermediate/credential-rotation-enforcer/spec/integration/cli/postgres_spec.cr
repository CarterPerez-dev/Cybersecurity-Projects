# ===================
# ©AngelaMos | 2026
# postgres_spec.cr
#
# Tests for cre commands on the Postgres database that DATABASE_URL names
#
# Each test gets a new database. Without a test server they are pending.
#
# Tests:
#   audit verify exits with 78 before the schema is there, 0 for a good log
#   It exits with 2 after a forged change, for which the trigger is disabled
#   check exits with 0 for an empty inventory, 1 for an overdue credential
#
# Connects to:
#   audit.cr, check.cr - the commands under test
#   cli.cr (support) - runs them without the developer's own configuration
#   postgres.cr - creates the databases
# ===================

require "../../spec_helper"
require "../../support/cli"
require "../../support/postgres"
require "../../../src/cre/policy/builder"

private def with_deployment(& : CRE::Persistence::Postgres::PostgresPersistence ->) : Nil
  PostgresSpec.with_database do |uri|
    CliSpec.workspace({"DATABASE_URL" => uri.to_s, "CRE_HMAC_KEY_HEX" => CliSpec::HMAC_KEY_HEX}) do
      persist = PostgresSpec.connect(uri)
      yield persist
    ensure
      persist.try(&.close)
    end
  end
end

describe CRE::Cli do
  it "verifies the audit log in the Postgres database that DATABASE_URL names" do
    with_deployment do |persist|
      CliSpec.run("audit", "verify").code.should eq 78
      persist.migrated?.should be_false

      persist.migrate!
      log = CRE::Audit::AuditLog.new(persist, CliSpec::HMAC_KEY_HEX.hexbytes)
      3.times { log.append("rotation.failed", "system", UUID.random, {"reason" => "denied"}) }
      CliSpec.run("audit", "verify").code.should eq 0

      persist.db.exec("ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update")
      persist.db.exec("UPDATE audit_events SET event_type = 'rotation.completed' WHERE seq = 2")
      CliSpec.run("audit", "verify").code.should eq 2
    end
  end

  it "checks the inventory in the Postgres database that DATABASE_URL names" do
    builder = CRE::Policy::Builder.new("rotate-monthly")
    builder.match { |_credential| true }
    builder.max_age(30.days)
    builder.enforce(CRE::Policy::Action::NotifyOnly)
    CRE::Policy.clear_registry!
    CRE::Policy::REGISTRY << builder.build

    with_deployment do |persist|
      persist.migrate!
      CliSpec.run("check").code.should eq 0
      persist.credentials.insert(CRE::Domain::Credential.new(
        id: UUID.random, external_id: "x", kind: :env_file, name: "x",
        tags: {} of String => String, created_at: Time.utc - 400.days,
      ))
      CliSpec.run("check").code.should eq 1
    end
  ensure
    CRE::Policy.clear_registry!
  end
end
