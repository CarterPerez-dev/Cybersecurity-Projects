# ===================
# ©AngelaMos | 2026
# persistence.cr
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

    # A backend in which a reader keeps others from writing has to override this.
    def allow_concurrent_readers : Nil
    end
  end
end
