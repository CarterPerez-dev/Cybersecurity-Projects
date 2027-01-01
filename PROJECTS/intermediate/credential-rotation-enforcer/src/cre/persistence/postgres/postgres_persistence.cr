# ===================
# ©AngelaMos | 2026
# postgres_persistence.cr
#
# Opens a Postgres database and hands out its repos
#
# This is the database for production. The daemon should connect as a role that
# owns no table, because an owner can switch off the triggers of the audit log.
# migrated? looks for the table audit_events, so that no command takes some
# other database for one of cre.
#
# Connects to:
#   bootstrap.cr - opens it for a postgres:// URL
#   persistence.cr - the class that it implements
#   migrations.cr (postgres) - migrate! applies the missing steps
#   *_repo.cr (postgres) - the four repos, created when they are first used
# ===================

require "db"
require "pg"
require "../persistence"
require "./migrations"
require "./credentials_repo"
require "./versions_repo"
require "./rotations_repo"
require "./audit_repo"

module CRE::Persistence::Postgres
  class PostgresPersistence < CRE::Persistence::Persistence
    @db : DB::Database
    @credentials : CredentialsRepo?
    @versions : VersionsRepo?
    @rotations : RotationsRepo?
    @audit : AuditRepo?

    def initialize(database_url : String)
      @db = DB.open(database_url)
    end

    def credentials : CredentialsRepo
      @credentials ||= CredentialsRepo.new(@db)
    end

    def versions : VersionsRepo
      @versions ||= VersionsRepo.new(@db)
    end

    def rotations : RotationsRepo
      @rotations ||= RotationsRepo.new(@db)
    end

    def audit : AuditRepo
      @audit ||= AuditRepo.new(@db)
    end

    def migrated? : Bool
      @db.query_one("SELECT to_regclass('audit_events') IS NOT NULL", as: Bool)
    end

    def migrate! : Nil
      Migrations.run(@db)
    end

    def close : Nil
      @db.close
    end

    def db : DB::Database
      @db
    end
  end
end
