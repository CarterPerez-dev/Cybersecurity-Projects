# ===================
# ©AngelaMos | 2026
# sqlite_persistence.cr
#
# Opens a SQLite file and hands out its repos
#
# This is the database for the demo and for small setups. The pool has a single
# connection, and another process that writes gets 5 seconds to finish. WAL
# lets the daemon write while somebody reads a long log. That mode is stored in
# the file, so opening one leaves it alone and only allow_concurrent_readers
# turns it on. synchronous is FULL, because with WAL and NORMAL a power cut can
# take back a commit.
#
# Connects to:
#   bootstrap.cr - opens it for a sqlite: URL
#   persistence.cr - the class that it implements
#   migrations.cr (sqlite) - migrate! applies the missing steps
#   *_repo.cr (sqlite) - the four repos, created when they are first used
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

    def allow_concurrent_readers : Nil
      @db.exec("PRAGMA journal_mode = WAL")
    end

    def db : DB::Database
      @db
    end

    private def setup_pragmas
      @db.exec("PRAGMA busy_timeout = #{BUSY_TIMEOUT_MS}")
      @db.exec("PRAGMA foreign_keys = ON")
      @db.exec("PRAGMA synchronous = FULL")
    end
  end
end
