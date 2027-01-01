# ===================
# ©AngelaMos | 2026
# rotations_repo.cr
#
# The rotations table in SQLite, with one rotation in flight per credential
#
# insert returns false while the credential has a rotation in flight. The check
# is a condition of the INSERT itself, because another process could start a
# rotation between a check and the insert. update_state returns false for a
# rotation that has ended, and keeps the failure_reason that is there unless it
# gets a new one. It also clears recorded, which mark_recorded sets.
#
# Connects to:
#   repos.cr - RotationsRepo, with IN_FLIGHT as the condition
#   sqlite_persistence.cr - creates it
#   rotation_orchestrator.cr - inserts a rotation and updates its state
#   audit_subscriber.cr - marks a rotation once the log has its end
# ===================

require "db"
require "uuid"
require "../repos"

module CRE::Persistence::Sqlite
  class RotationsRepo < CRE::Persistence::RotationsRepo
    SELECT_COLS = "id, credential_id, rotator_kind, state, started_at, completed_at, failure_reason, notify_via"

    def initialize(@db : DB::Database | DB::Connection)
    end

    def insert(rotation : RotationRecord) : Bool
      @db.exec(
        "INSERT INTO rotations (#{SELECT_COLS}) SELECT ?, ?, ?, ?, ?, ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM rotations WHERE credential_id = ? AND #{IN_FLIGHT})",
        rotation.id.to_s, rotation.credential_id.to_s,
        rotation.rotator_kind.to_s, rotation.state.to_s,
        rotation.started_at.to_rfc3339,
        rotation.completed_at.try(&.to_rfc3339),
        rotation.failure_reason,
        channels_as_text(rotation.channels),
        rotation.credential_id.to_s,
      ).rows_affected > 0
    end

    def update_state(id : UUID, state : RotationState, error : String? = nil) : Bool
      completed_at = TERMINAL_STATES.includes?(state) ? Time.utc.to_rfc3339 : nil
      @db.exec(
        "UPDATE rotations SET state = ?, completed_at = ?, failure_reason = COALESCE(?, failure_reason), recorded = 0 WHERE id = ? AND #{IN_FLIGHT}",
        state.to_s, completed_at, error, id.to_s,
      ).rows_affected > 0
    end

    def mark_recorded(id : UUID) : Nil
      @db.exec("UPDATE rotations SET recorded = 1 WHERE id = ?", id.to_s)
    end

    def in_flight : Array(RotationRecord)
      all_where(IN_FLIGHT)
    end

    def unrecorded : Array(RotationRecord)
      all_where(UNRECORDED)
    end

    def completed_since(time : Time) : Int32
      @db.query_one(
        "SELECT count(*) FROM rotations WHERE state = ? AND completed_at >= ?",
        RotationState::Completed.to_s, time.to_rfc3339,
        as: Int64,
      ).to_i32
    end

    private def all_where(condition : String) : Array(RotationRecord)
      @db.query_all(
        "SELECT #{SELECT_COLS} FROM rotations WHERE #{condition} ORDER BY started_at",
        as: {String, String, String, String, String, String?, String?, String},
      ).map { |row| row_to_record(row) }
    end

    private def row_to_record(row) : RotationRecord
      RotationRecord.new(
        id: UUID.new(row[0]),
        credential_id: UUID.new(row[1]),
        rotator_kind: Domain::CredentialKind.parse(row[2]),
        state: RotationState.parse(row[3]),
        started_at: Time.parse_rfc3339(row[4]),
        completed_at: row[5].try { |s| Time.parse_rfc3339(s) },
        failure_reason: row[6],
        channels: channels_from(row[7]),
      )
    end
  end
end
