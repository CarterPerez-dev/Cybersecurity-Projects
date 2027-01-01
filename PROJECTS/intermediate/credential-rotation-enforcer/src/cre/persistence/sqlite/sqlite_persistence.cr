# ===================
# ©AngelaMos | 2026
# sqlite_persistence.cr
# ===================

require "db"
require "sqlite3"
require "../persistence"
require "./migrations"
require "./credentials_repo"
require "./versions_repo"
require "./rotations_repo"
require "./audit_repo"

module CRE::Persistence::Sqlite
  class SqlitePersistence < CRE::Persistence::Persistence
    BUSY_TIMEOUT_MS = 5000

    @db : DB::Database
    @credentials : CredentialsRepo?
    @versions : VersionsRepo?
    @rotations : RotationsRepo?
    @audit : AuditRepo?

    def initialize(path : String)
      @db = DB.open("sqlite3:#{URI.encode_www_form(path)}?max_pool_size=1")
      setup_pragmas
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
      @db.query_one("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'audit_events'", as: Int64) > 0
    end

    def migrate! : Nil
      Migrations.run(@db)
    end

    def close : Nil
      @db.close
    end

    # Without WAL a write has to wait for every reader, and 'cre audit verify' on a long log reads
    # for longer than a write should wait. The mode is stored in the file, so opening a database
    # does not set it: whoever only reads has to leave a backup as it is.
    def allow_concurrent_readers : Nil
      @db.exec("PRAGMA journal_mode = WAL")
    end

    def db : DB::Database
      @db
    end

    # FULL, because in WAL mode NORMAL lets a power cut take back what was already committed.
    private def setup_pragmas
      @db.exec("PRAGMA busy_timeout = #{BUSY_TIMEOUT_MS}")
      @db.exec("PRAGMA foreign_keys = ON")
      @db.exec("PRAGMA synchronous = FULL")
    end
  end
end
