# ===================
# ©AngelaMos | 2026
# postgres.cr
#
# Databases and roles on the Postgres server of the integration specs
#
# The specs empty every table, and DATABASE_URL may hold an operator's real
# database. So the server is only used if the name of that database ends in
# _test. Without such a server, every spec that needs one is pending.
#
# Key exports:
#   PostgresSpec.with_database - a new database that is dropped afterwards
#   PostgresSpec.migrate_to - gives it the schema of an earlier version
#   PostgresSpec.with_roles - an owner role and a daemon role
#   PostgresSpec.connect - opens a database, also as one of these roles
#
# Connects to:
#   postgres_persistence.cr - the adapter that connect returns
#   justfile - db-up starts such a server, test-integration names it
# ===================

require "uri"
require "../../src/cre/persistence/postgres/postgres_persistence"

module PostgresSpec
  SERVER = test_database(ENV["DATABASE_URL"]?)

  def self.test_database(url : String?) : String?
    url if url && url.starts_with?("postgres") && URI.parse(url).path.ends_with?("_test")
  end

  def self.database_url : String
    SERVER || pending!("needs a Postgres server, see 'just db-up' and 'just test-integration'")
  end

  def self.with_database(owner : String? = nil, & : URI ->) : Nil
    name = "cre_spec_#{Random::Secure.hex(6)}"
    admin = DB.open(database_url)
    admin.exec("CREATE DATABASE #{name}#{" OWNER #{owner}" if owner}")
    begin
      uri = URI.parse(database_url)
      uri.path = "/#{name}"
      yield uri
    ensure
      admin.exec("DROP DATABASE #{name} WITH (FORCE)")
      admin.close
    end
  end

  def self.with_roles(& : String, String ->) : Nil
    suffix = Random::Secure.hex(6)
    owner, daemon = "cre_owner_#{suffix}", "cre_daemon_#{suffix}"
    admin = DB.open(database_url)
    [owner, daemon].each { |role| admin.exec("CREATE ROLE #{role} LOGIN PASSWORD '#{role}'") }
    begin
      yield owner, daemon
    ensure
      [owner, daemon].each { |role| admin.exec("DROP ROLE #{role}") }
      admin.close
    end
  end

  def self.migrate_to(persist : CRE::Persistence::Postgres::PostgresPersistence, step : Int32) : Nil
    persist.db.exec("CREATE TABLE schema_migrations (version INT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())")
    CRE::Persistence::Postgres::Migrations::MIGRATIONS.select(&.version.<=(step)).each do |migration|
      migration.statements.each { |statement| persist.db.exec(statement) }
      persist.db.exec("INSERT INTO schema_migrations (version) VALUES ($1)", migration.version)
    end
  end

  def self.connect(uri : URI, role : String? = nil) : CRE::Persistence::Postgres::PostgresPersistence
    target = uri.dup
    target.user = target.password = role if role
    CRE::Persistence::Postgres::PostgresPersistence.new(target.to_s)
  end
end
