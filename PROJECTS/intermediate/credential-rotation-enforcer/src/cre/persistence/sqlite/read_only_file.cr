# ===================
# ©AngelaMos | 2026
# read_only_file.cr
#
# Finds a way to read a SQLite file that creates no other and changes no data
#
# In WAL mode, a database has a log beside it, cre.db-wal, and an index of that
# log, cre.db-shm. SQLite creates both for whoever opens the database. If that
# process is killed, they stay and belong to its account, and the daemon may not
# be able to open them. So it depends on what is there already. With a log and
# an index, somebody has the database open or was killed, and SQLite uses both
# as usual. It may write to the index, which has nothing that is not in the log.
# A log without an index comes from a copy, and SQLite can keep the index in
# memory. Without a log, immutable=1 tells it that nobody changes the file. In
# the last two cases no lock keeps others away. So whoever has read asks
# changed? afterwards, and reads again if it is true. Whoever closes the
# database last moves the log into cre.db, which is turned off here. Only an
# empty log may go: if the daemon stops right before the file is opened, SQLite
# has just created that log. Behind a symbolic link, SQLite looks for these
# files beside the target, so the path is resolved first. A change that was
# broken off in a rollback journal is undone as usual, because the file cannot
# be read before that.
#
# Key exports:
#   ReadOnlyFile - the name to open, prepare for the connection, and changed?
#
# Connects to:
#   sqlite_persistence.cr - opens a database with it that it must not change
#   bootstrap.cr - reads again when changed? is true
# ===================

require "db"
require "sqlite3"
require "uri"

lib LibSQLite3
  fun db_config = sqlite3_db_config(SQLite3, Int32, ...) : Int32
end

module CRE::Persistence::Sqlite
  class ReadOnlyFile
    NO_CHECKPOINT_ON_CLOSE = 1006

    WITHOUT_LOCKS = "vfs=unix-none"
    NEVER_CHANGES = "immutable=1"

    @before : Array({Time, Int64}?)

    def initialize(path : String)
      @path = File.realpath(path)
      @log = "#{@path}-wal"
      @before = state
      @has_log = File.exists?(@log)
      @shared = File.exists?("#{@path}-journal") || (@has_log && File.exists?("#{@path}-shm"))
    end

    def name : String
      return @path if @shared
      "file://#{URI.encode_path(@path)}?#{@has_log ? WITHOUT_LOCKS : NEVER_CHANGES}"
    end

    def prepare(db : DB::Database) : Nil
      db.exec("PRAGMA locking_mode = EXCLUSIVE") unless @shared
      db.exec("PRAGMA query_only = ON")
      db.exec("PRAGMA schema_version")
      leave_log(db) unless @shared && File.info?(@log).try(&.size) == 0
    end

    def changed? : Bool
      !@shared && state != @before
    end

    private def state : Array({Time, Int64}?)
      [@path, @log].map { |file| File.info?(file).try { |info| {info.modification_time, info.size} } }
    end

    private def leave_log(db : DB::Database) : Nil
      db.using_connection do |connection|
        LibSQLite3.db_config(connection.as(SQLite3::Connection), NO_CHECKPOINT_ON_CLOSE, 1, Pointer(Int32).null)
      end
    end
  end
end
