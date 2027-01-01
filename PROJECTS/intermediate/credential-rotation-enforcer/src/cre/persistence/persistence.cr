# ===================
# ©AngelaMos | 2026
# persistence.cr
#
# What cre expects of its database, whether SQLite or Postgres
#
# The commands and the engine work with this class and do not know which of the
# two is behind it. A command that only reads asks readable? instead of calling
# migrate!, because it must not change a byte of a backup. Another process
# closes a rotation that takes too long. So whatever a rotation does to its
# credential or to a file belongs into the block of while_in_flight. It runs in
# one transaction, during which nobody can close the rotation, and not at all
# once somebody has. With wait: false, the block does not run either if another
# session has the rotation locked. The last two methods do nothing here. SQLite
# overrides both, because a reader could keep others from writing there, or read
# a file that somebody is changing.
#
# Key exports:
#   Persistence - abstract class with the four repos and the migrations
#   SchemaError - this role cannot bring the schema up to date
#
# Connects to:
#   repos.cr - the repos that it hands out
#   sqlite_persistence.cr, postgres_persistence.cr - implement it
#   bootstrap.cr - opens it for the commands, to read or to write
#   rotation_orchestrator.cr - works in the block of while_in_flight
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

    abstract def while_in_flight(rotation_id : UUID, wait : Bool = true, & : Repos ->) : Bool

    abstract def migrated? : Bool
    abstract def readable? : Bool
    abstract def migrate! : Nil
    abstract def close : Nil

    def allow_concurrent_readers : Nil
    end

    def changed_while_reading? : Bool
      false
    end
  end
end
