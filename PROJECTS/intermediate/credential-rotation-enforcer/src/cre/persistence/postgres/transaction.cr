# ===================
# ©AngelaMos | 2026
# transaction.cr
#
# A transaction in Postgres that does not wait for a locked row for ever
#
# A lock lasts as long as the transaction of whoever has it. People edit rows by
# hand, and one of them may forget to commit. One fiber of the daemon does all
# rotations, so it would stand still until then. The question before the
# transaction is for a connection that the server has dropped, because the pool
# replaces it then. Nothing does so within a transaction, and its block may
# rename a file, so it cannot simply run again. Whoever has a connection is in
# such a transaction already, and stays in it.
#
# Key exports:
#   Postgres.waiting_at_most - raises if a statement of its block waits longer
#   Postgres::LOCK_PATIENCE - how long that is in production
#
# Connects to:
#   rotations_repo.cr (postgres) - begins and changes a rotation in it
#   postgres_persistence.cr - changes a rotation and its credential in it
# ===================

require "db"
require "pg"

module CRE::Persistence::Postgres
  LOCK_PATIENCE      = 30.seconds
  LOCK_NOT_AVAILABLE = "55P03"

  def self.waiting_at_most(patience : Time::Span, db : DB::Database | DB::Connection, & : DB::Connection -> Bool) : Bool
    return yield db if db.is_a?(DB::Connection)

    db.scalar("SELECT 1")
    done = db.transaction do |tx|
      tx.connection.exec("SET LOCAL lock_timeout = #{patience.total_milliseconds.to_i}")
      yield tx.connection
    end
    done == true
  rescue ex : PQ::PQError
    raise ex unless ex.field_message(:code) == LOCK_NOT_AVAILABLE
    raise DB::Error.new("another session has locked the row of this rotation or of its credential for more than #{patience.total_seconds.to_i} seconds", cause: ex)
  end
end
