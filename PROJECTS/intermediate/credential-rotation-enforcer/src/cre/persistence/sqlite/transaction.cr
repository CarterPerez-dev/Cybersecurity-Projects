# ===================
# ©AngelaMos | 2026
# transaction.cr
#
# A transaction in SQLite beside which no other process can write
#
# BEGIN IMMEDIATE takes the write lock before the first read. After a plain BEGIN
# another process could write between reading and writing, and both would build
# on the same state. SQLite is used through a single connection, so the block
# has to work with the one that it gets: any other query waits for that
# connection and times out.
#
# Connects to:
#   audit_repo.cr (sqlite) - appends to the log in it
#   sqlite_persistence.cr - changes a rotation and its credential in it
#   migrations.cr (sqlite) - applies each step in it
# ===================

require "db"

module CRE::Persistence::Sqlite
  def self.exclusively(db : DB::Database, & : DB::Connection -> T) : T forall T
    db.using_connection do |connection|
      connection.exec("BEGIN IMMEDIATE")
      begin
        result = yield connection
        connection.exec("COMMIT")
        result
      rescue ex
        connection.exec("ROLLBACK") rescue nil
        raise ex
      end
    end
  end
end
