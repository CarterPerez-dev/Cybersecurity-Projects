# ===================
# ©AngelaMos | 2026
# rotations_repo.cr
#
# The rotations table in Postgres, with one rotation in flight per credential
#
# insert returns false while the credential has a rotation in flight. The unique
# index rotations_one_in_flight_per_cred refuses the second row, so this holds
# for two processes that start at the same moment as well. update_state returns
# false for a rotation that has ended, and keeps the failure_reason that is
# there unless it gets a new one. It also clears recorded, which mark_recorded
# sets. insert and update_state raise when somebody keeps the row locked, or
# the credential, whose deletion Postgres waits for before it accepts a row that
# refers to it. unrecorded and mark_recorded pass over a locked row instead,
# because the audit log must not wait for it. It gets its turn when it is free.
#
# Connects to:
#   repos.cr - RotationsRepo, and the states that end a rotation
#   transaction.cr (postgres) - limits how long insert and update_state wait
#   migrations.cr (postgres) - creates that index
#   postgres_persistence.cr - creates it
#   rotation_orchestrator.cr - inserts a rotation and updates its state
#   audit_subscriber.cr - marks a rotation once the log has its end
# ===================

require "db"
require "uuid"
require "../repos"
require "./transaction"

module CRE::Persistence::Postgres
  class RotationsRepo < CRE::Persistence::RotationsRepo
    SELECT_COLS = "id::text, credential_id::text, rotator_kind, state, started_at, completed_at, failure_reason, notify_via"
    IF_FREE     = "FOR UPDATE SKIP LOCKED"

    def initialize(@db : DB::Database | DB::Connection, @lock_patience : Time::Span)
    end

    def insert(rotation : RotationRecord) : Bool
      write(
        "INSERT INTO rotations (id, credential_id, rotator_kind, state, started_at, completed_at, failure_reason, notify_via) VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING",
        rotation.id.to_s, rotation.credential_id.to_s,
        rotation.rotator_kind.to_s, rotation.state.to_s,
        rotation.started_at, rotation.completed_at, rotation.failure_reason,
        channels_as_text(rotation.channels),
      )
    end

    def update_state(id : UUID, state : RotationState, error : String? = nil) : Bool
      completed_at = TERMINAL_STATES.includes?(state) ? Time.utc : nil
      write(
        "UPDATE rotations SET state = $1, completed_at = $2, failure_reason = COALESCE($3, failure_reason), recorded = false WHERE id = $4::uuid AND #{IN_FLIGHT}",
        state.to_s, completed_at, error, id.to_s,
      )
    end

    def mark_recorded(id : UUID) : Nil
      @db.exec("UPDATE rotations SET recorded = true WHERE id = (SELECT id FROM rotations WHERE id = $1::uuid #{IF_FREE})", id.to_s)
    end

    def in_flight : Array(RotationRecord)
      all_where(IN_FLIGHT)
    end

    def unrecorded : Array(RotationRecord)
      all_where(UNRECORDED, IF_FREE)
    end

    def completed_since(time : Time) : Int32
      @db.query_one(
        "SELECT count(*) FROM rotations WHERE state = $1 AND completed_at >= $2",
        RotationState::Completed.to_s, time,
        as: Int64,
      ).to_i32
    end

    private def write(sql : String, *values) : Bool
      Postgres.waiting_at_most(@lock_patience, @db) { |connection| connection.exec(sql, *values).rows_affected > 0 }
    end

    private def all_where(condition : String, lock : String = "") : Array(RotationRecord)
      @db.query_all(
        "SELECT #{SELECT_COLS} FROM rotations WHERE #{condition} ORDER BY started_at #{lock}",
        as: {String, String, String, String, Time, Time?, String?, String},
      ).map { |row| row_to_record(row) }
    end

    private def row_to_record(row) : RotationRecord
      RotationRecord.new(
        id: UUID.new(row[0]),
        credential_id: UUID.new(row[1]),
        rotator_kind: Domain::CredentialKind.parse(row[2]),
        state: RotationState.parse(row[3]),
        started_at: row[4],
        completed_at: row[5],
        failure_reason: row[6],
        channels: channels_from(row[7]),
      )
    end
  end
end
