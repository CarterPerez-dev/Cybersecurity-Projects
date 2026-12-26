# ===================
# ©AngelaMos | 2026
# postgres.cr
# ===================

require "uri"
require "../../src/cre/persistence/postgres/postgres_persistence"

module PostgresSpec
  SERVER = test_database(ENV["DATABASE_URL"]?)

  # The specs empty every table, and an operator has the real database in the same variable.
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

  def self.connect(uri : URI, role : String? = nil) : CRE::Persistence::Postgres::PostgresPersistence
    target = uri.dup
    target.user = target.password = role if role
    CRE::Persistence::Postgres::PostgresPersistence.new(target.to_s)
  end
end
