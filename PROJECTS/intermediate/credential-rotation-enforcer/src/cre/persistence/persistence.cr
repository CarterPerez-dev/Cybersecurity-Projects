# ===================
# ©AngelaMos | 2026
# persistence.cr
#
# What cre expects of its database, whether SQLite or Postgres
#
# The commands and the engine work with this class and do not know which of the
# two is behind it. allow_concurrent_readers does nothing here: a backend in
# which a reader keeps others from writing has to override it, as SQLite does.
#
# Key exports:
#   Persistence - abstract class with the four repos and the migrations
#   SchemaError - this role cannot bring the schema up to date
#
# Connects to:
#   repos.cr - the repos that it hands out
#   sqlite_persistence.cr, postgres_persistence.cr - implement it
#   engine.cr - calls allow_concurrent_readers when it starts
#   cli.cr - ends with exit code 78 on a SchemaError
# ===================

require "./repos"

module CRE::Persistence
  class SchemaError < Exception; end

  abstract class Persistence
    abstract def credentials : CredentialsRepo
    abstract def versions : VersionsRepo
    abstract def rotations : RotationsRepo
    abstract def audit : AuditRepo

    abstract def migrated? : Bool
    abstract def migrate! : Nil
    abstract def close : Nil

    def allow_concurrent_readers : Nil
    end
  end
end
