# ===================
# ©AngelaMos | 2026
# migrate_spec.cr
#
# Tests that 'cre migrate' creates the schema, upgrades it and can be run again
#
# Connects to:
#   migrate.cr - the code under test
#   migrations.cr (sqlite) - lists the steps that have to be applied
#   cli.cr (support) - runs cre in an empty folder
# ===================

require "../../../spec_helper"
require "../../../support/cli"

describe CRE::Cli::Commands::Migrate do
  it "creates the schema and can be run again" do
    CliSpec.workspace do
      2.times { CliSpec.run("migrate", "--db=sqlite:cre.db").code.should eq 0 }

      DB.open("sqlite3:cre.db") do |db|
        applied = db.query_all("SELECT version FROM schema_migrations ORDER BY version", as: Int32)
        applied.should eq CRE::Persistence::Sqlite::Migrations::MIGRATIONS.map(&.version)
      end
    end
  end

  it "keeps the rotations of an earlier version, and nothing that cre does not read" do
    CliSpec.workspace do
      CliSpec.create_database_at(5)
      ended = {UUID.random.to_s, UUID.random.to_s, "EnvFile", "Failed", "2026-01-15T00:00:00Z", "2026-01-15T00:01:00Z", "denied"}
      running = {UUID.random.to_s, UUID.random.to_s, "VaultDynamic", "Committing", "2026-01-16T00:00:00Z", nil, nil}
      DB.open("sqlite3:cre.db") do |db|
        {ended, running}.each do |row|
          db.exec("INSERT INTO rotations (id, credential_id, rotator_kind, state, started_at, completed_at, failure_reason) VALUES (?, ?, ?, ?, ?, ?, ?)", *row)
        end
      end

      CliSpec.run("migrate").code.should eq 0

      DB.open("sqlite3:cre.db") do |db|
        columns = db.query_all("SELECT name FROM pragma_table_info('rotations')", as: String)
        columns.should eq %w[id credential_id rotator_kind state started_at completed_at failure_reason recorded notify_via]
        rows = db.query_all("SELECT #{columns.join(", ")} FROM rotations ORDER BY started_at", as: {String, String, String, String, String, String?, String?, Bool, String})
        rows.should eq [{*ended, true, ""}, {*running, true, ""}]
        db.query_all("SELECT name FROM sqlite_master WHERE type = 'table'", as: String).should_not contain "kek_versions"
      end
    end
  end
end
