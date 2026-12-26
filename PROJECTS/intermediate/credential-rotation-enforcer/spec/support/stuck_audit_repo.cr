# ===================
# ©AngelaMos | 2026
# stuck_audit_repo.cr
# ===================

require "../../src/cre/persistence/sqlite/sqlite_persistence"

class StuckAuditRepo < CRE::Persistence::Sqlite::AuditRepo
  def exclusively(& : CRE::Persistence::Sqlite::AuditRepo -> T) : T forall T
    sleep
    super { |audit| yield audit }
  end
end

class CRE::Persistence::Sqlite::SqlitePersistence
  setter audit : AuditRepo?
end
