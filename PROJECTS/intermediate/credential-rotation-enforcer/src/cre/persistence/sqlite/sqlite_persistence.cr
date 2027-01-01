# ===================
# ©AngelaMos | 2026
# sqlite_persistence.cr
#
# Opens a SQLite file and hands out its repos
#
# This is the database for the demo and for small setups. The pool has a single
# connection, and another process that writes gets 5 seconds to finish. WAL
# lets the daemon write while somebody reads a long log. That mode is stored in
# the file, so only allow_concurrent_readers turns it on. SQLite does not wait
# for another writer at that point, so it tries again itself. synchronous is
# FULL, because with WAL and NORMAL a power cut can take back a commit. With
# read_only, the files stay as they are. SQLite is told how with a URI for the
# name of the file, so any other name must not begin like one. The driver does
# not say why it cannot open a file, so why_refused asks SQLite itself. On
# closing, SQLite repeats the error of a statement that has failed before. close
# leaves it out, because whoever ran the statement has got it already.
#
# Connects to:
#   bootstrap.cr - opens it for a sqlite: URL, to read or to write
#   persistence.cr - the class that it implements
#   read_only_file.cr - says how to open a file that must not change
#   transaction.cr - keeps other processes out during while_in_flight
#   migrations.cr (sqlite) - migrate! applies the missing steps
#   *_repo.cr (sqlite) - the four repos, created when they are first used
# ===================

require "db"
require "sqlite3"
require "../persistence"
require "./migrations"
require "./read_only_file"
require "./transaction"
require "./credentials_repo"
require "./versions_repo"
require "./rotations_repo"
require "./audit_repo"

lib LibSQLite3
  fun system_errno = sqlite3_system_errno(SQLite3) : Int32
  fun config = sqlite3_config(Int32, ...) : Int32
end

module CRE::Persistence::Sqlite
  class SqlitePersistence < CRE::Persistence::Persistence
    BUSY_TIMEOUT = 5.seconds
    RETRY_PAUSE  = 20.milliseconds

    FILE_NAMES_MAY_BE_URIS = 17

    LibSQLite3.config(FILE_NAMES_MAY_BE_URIS, 1)

    @source : ReadOnlyFile?
    @db : DB::Database
    @credentials : CredentialsRepo?
    @versions : VersionsRepo?
    @rotations : RotationsRepo?
    @audit : AuditRepo?

    def initialize(path : String, read_only : Bool = false, @patience : Time::Span = BUSY_TIMEOUT)
      @source = ReadOnlyFile.new(path) if read_only
      @db = SqlitePersistence.open(path, @source, @patience)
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

    def while_in_flight(rotation_id : UUID, wait : Bool = true, & : Repos ->) : Bool
      Sqlite.exclusively(@db) do |connection|
        repos = Repos.new(CredentialsRepo.new(connection), VersionsRepo.new(connection), RotationsRepo.new(connection))
        in_flight = repos.rotations.in_flight?(rotation_id)
        yield repos if in_flight
        in_flight
      end
    end

    def migrated? : Bool
      Migrations.table?(@db, "audit_events")
    end

    def readable? : Bool
      Migrations.applied_versions(@db).includes?(Migrations::OLDEST_READABLE)
    end

    def migrate! : Nil
      Migrations.run(@db)
    end

    def changed_while_reading? : Bool
      @source.try(&.changed?) || false
    end

    def close : Nil
      @db.close
    rescue SQLite3::Exception
    end

    def allow_concurrent_readers : Nil
      patience_ends = Time.instant + @patience
      loop do
        @db.exec("PRAGMA journal_mode = WAL")
        break
      rescue ex : SQLite3::Exception
        raise ex unless ex.code == LibSQLite3::Code::BUSY.value && Time.instant < patience_ends
        sleep RETRY_PAUSE
      end
    end

    def db : DB::Database
      @db
    end

    protected def self.open(path : String, source : ReadOnlyFile?, patience : Time::Span) : DB::Database
      name = source ? source.name : path.sub(/\Afile:/, "./file:")
      db = DB.open("sqlite3:#{URI.encode_www_form(name)}?max_pool_size=1")
      db.exec("PRAGMA busy_timeout = #{patience.total_milliseconds.to_i}")
      if source
        source.prepare(db)
      else
        db.exec("PRAGMA foreign_keys = ON")
        db.exec("PRAGMA synchronous = FULL")
      end
      db
    rescue ex : DB::ConnectionRefused
      raise DB::ConnectionRefused.new(why_refused(path), cause: ex)
    rescue ex : SQLite3::Exception
      db.try(&.close)
      raise DB::ConnectionRefused.new(ex.message, cause: ex)
    end

    private def self.why_refused(path : String) : String
      LibSQLite3.open_v2(path, out db, SQLite3::Flag::READWRITE | SQLite3::Flag::CREATE, nil)
      reason = "#{String.new(LibSQLite3.errmsg(db))}: #{Errno.new(LibSQLite3.system_errno(db)).message}"
      LibSQLite3.close(db)
      reason
    end
  end
end
