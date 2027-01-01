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
#   An older schema is read without an upgrade, or refused with 78
#   check exits with 0 for an empty inventory, 1 for an overdue credential
#
# Connects to:
#   audit.cr, check.cr, export.cr - the commands under test
#   cli.cr (support) - runs them without the developer's own configuration
#   daemon.cr (support) - has the policy for check
#   postgres.cr - creates the databases
# ===================

require "../../spec_helper"
require "../../support/cli"
require "../../support/daemon"
require "../../support/postgres"

private OLDEST_READABLE = CRE::Persistence::Postgres::Migrations::OLDEST_READABLE

private READERS = {"check", "audit verify", "export --allow-unsigned"}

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

private def schema_version(persist) : Int32
  persist.db.query_one("SELECT max(version) FROM schema_migrations", as: Int32)
end

describe CRE::Cli do
  before_each do
    CRE::Policy.clear_registry!
    CRE::Policy::REGISTRY << DaemonSpec.policy
  end

  after_each { CRE::Policy.clear_registry! }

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

  it "reads an older schema as it is, and leaves the upgrade of one that is too old to cre migrate" do
    with_deployment do |persist|
      PostgresSpec.migrate_to(persist, OLDEST_READABLE)
      CRE::Audit::AuditLog.new(persist, CliSpec::HMAC_KEY_HEX.hexbytes).append("e", "s", nil, {"k" => "v"})
      READERS.each { |command| CliSpec.run(command.split).code.should eq 0 }
      schema_version(persist).should eq OLDEST_READABLE
    end

    with_deployment do |persist|
      PostgresSpec.migrate_to(persist, OLDEST_READABLE - 1)
      READERS.each do |command|
        result = CliSpec.run(command.split)
        result.code.should eq 78
        result.errors.should contain "cre migrate"
      end
      schema_version(persist).should eq OLDEST_READABLE - 1
    end
  end

  it "checks the inventory in the Postgres database that DATABASE_URL names" do
    with_deployment do |persist|
      persist.migrate!
      CliSpec.run("check").code.should eq 0
      persist.credentials.insert(DaemonSpec.credential)
      CliSpec.run("check").code.should eq 1
    end
  end
end
