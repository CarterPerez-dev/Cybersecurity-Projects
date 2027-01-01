# ===================
# ©AngelaMos | 2026
# migrate_spec.cr
#
# Tests that 'cre migrate' creates the schema and can be run again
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
end
