# ===================
# ©AngelaMos | 2026
# postgres_persistence.cr
#
# Opens a Postgres database and hands out its repos
#
# This is the database for production. The daemon should connect as a role that
# owns no table, because an owner can switch off the triggers of the audit log.
# migrated? looks for the table audit_events, so that no command takes some
# other database for one of cre. while_in_flight locks the row of the rotation,
# and with wait: false it passes over a row that is locked.
#
# Connects to:
#   bootstrap.cr - opens it for a postgres:// URL
#   persistence.cr - the class that it implements
#   transaction.cr (postgres) - limits how long while_in_flight waits
#   migrations.cr (postgres) - migrate! applies the missing steps
#   *_repo.cr (postgres) - the four repos, created when they are first used
# ===================

require "db"
require "pg"
require "../persistence"
require "./migrations"
require "./transaction"
require "./credentials_repo"
require "./versions_repo"
require "./rotations_repo"
require "./audit_repo"

module CRE::Persistence::Postgres
  class PostgresPersistence < CRE::Persistence::Persistence
    LOCK_ROTATION = "SELECT 1 FROM rotations WHERE id = $1::uuid AND #{RotationsRepo::IN_FLIGHT} FOR UPDATE"
    LOCK_IF_FREE  = "#{LOCK_ROTATION} SKIP LOCKED"

    @db : DB::Database
    @credentials : CredentialsRepo?
    @versions : VersionsRepo?
    @rotations : RotationsRepo?
    @audit : AuditRepo?

    def initialize(database_url : String, @lock_patience : Time::Span = LOCK_PATIENCE)
      @db = DB.open(database_url)
    end

    def credentials : CredentialsRepo
      @credentials ||= CredentialsRepo.new(@db)
    end

    def versions : VersionsRepo
      @versions ||= VersionsRepo.new(@db)
    end

    def rotations : RotationsRepo
      @rotations ||= RotationsRepo.new(@db, @lock_patience)
    end

    def audit : AuditRepo
      @audit ||= AuditRepo.new(@db)
    end

    def while_in_flight(rotation_id : UUID, wait : Bool = true, & : Repos ->) : Bool
      Postgres.waiting_at_most(@lock_patience, @db) do |connection|
        next false if connection.query_one?(wait ? LOCK_ROTATION : LOCK_IF_FREE, rotation_id.to_s, as: Int32).nil?
        yield Repos.new(CredentialsRepo.new(connection), VersionsRepo.new(connection), RotationsRepo.new(connection, @lock_patience))
        true
      end
    end

    def migrated? : Bool
      @db.query_one("SELECT to_regclass('audit_events') IS NOT NULL", as: Bool)
    end

    def readable? : Bool
      Migrations.applied_versions(@db).includes?(Migrations::OLDEST_READABLE)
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
