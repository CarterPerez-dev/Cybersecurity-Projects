# ===================
# ©AngelaMos | 2026
# stuck_audit_repo.cr
#
# Audit repo that never answers, as if its table were locked for good
#
# exclusively sleeps for ever, so every append and every seal waits, and waiting
# counts them. This file also gives SqlitePersistence a setter with which a spec
# puts the repo in.
#
# Connects to:
#   audit_repo.cr (sqlite) - the class that it extends
#   engine_spec.cr, daemon_spec.cr - stop while the audit log is stuck
# ===================

require "../../src/cre/persistence/sqlite/sqlite_persistence"

class StuckAuditRepo < CRE::Persistence::Sqlite::AuditRepo
  getter waiting = 0

  def exclusively(& : CRE::Persistence::Sqlite::AuditRepo -> T) : T forall T
    @waiting += 1
    sleep
    super { |audit| yield audit }
  end
end

class CRE::Persistence::Sqlite::SqlitePersistence
  setter audit : AuditRepo?
end
