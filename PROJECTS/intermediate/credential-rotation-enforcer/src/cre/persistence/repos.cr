# ===================
# ©AngelaMos | 2026
# repos.cr
# ===================

require "db"
require "log"
require "uuid"
require "../domain/credential"
require "../domain/credential_version"
require "../explain"

module CRE::Persistence
  enum RotationState
    Pending
    Generating
    Applying
    Verifying
    Committing
    Completed
    Failed
    Aborted
    Inconsistent
  end

  # The partial indexes in Postgres::Migrations name these states too. Adding one here needs a
  # migration step there, or a rotation that ends in it blocks its credential for good.
  TERMINAL_STATES = [RotationState::Completed, RotationState::Failed, RotationState::Aborted, RotationState::Inconsistent]

  record RotationRecord,
    id : UUID,
    credential_id : UUID,
    rotator_kind : Domain::CredentialKind,
    state : RotationState,
    started_at : Time,
    completed_at : Time?,
    failure_reason : String?

  record AuditEntry,
    seq : Int64,
    event_id : UUID,
    occurred_at : Time,
    event_type : String,
    actor : String,
    target_id : UUID?,
    payload : String,
    prev_hash : Bytes,
    content_hash : Bytes,
    hmac : Bytes,
    hmac_key_version : Int32

  record AuditBatch,
    id : UUID,
    start_seq : Int64,
    end_seq : Int64,
    merkle_root : Bytes,
    signature : Bytes,
    signing_key_version : Int32,
    sealed_at : Time

  record UnreadableRow, id : String, error : String

  # Operators write credentials rows by hand, so one that does not parse is normal. 'all' leaves it
  # out, because failing would stop enforcement for every other credential. Whoever has to know that
  # the inventory is complete asks 'unreadable'.
  abstract class CredentialsRepo
    Log = ::Log.for("cre.credentials")

    abstract def insert(c : Domain::Credential) : Nil
    abstract def update(c : Domain::Credential) : Nil
    abstract def find(id : UUID) : Domain::Credential?
    abstract def find_by_external(kind : Domain::CredentialKind, external_id : String) : Domain::Credential?
    abstract def all : Array(Domain::Credential)
    abstract def unreadable : Array(UnreadableRow)

    # Reads the columns that follow id, in the order of SELECT_COLS.
    private abstract def read_credential(id : UUID, rs : DB::ResultSet) : Domain::Credential

    private def readable(rs : DB::ResultSet) : Array(Domain::Credential)
      read_rows(rs).compact_map do |row|
        next row if row.is_a?(Domain::Credential)
        Log.error { "credential row #{row.id} cannot be read, so no policy applies to it: #{row.error}" }
        nil
      end
    end

    private def unreadable_among(rs : DB::ResultSet) : Array(UnreadableRow)
      read_rows(rs).select(UnreadableRow)
    end

    # One row at a time, because some values already fail in the driver, such as a BLOB in SQLite
    # or an infinite timestamp in Postgres, and would take the rest of the result with them.
    #
    # SQLite compares ids as text. One that is spelled in another way than UUID#to_s does would be
    # listed here, and then never be found when it is rotated.
    private def read_rows(rs : DB::ResultSet) : Array(Domain::Credential | UnreadableRow)
      rows = [] of Domain::Credential | UnreadableRow
      rs.each do
        id = rs.read.to_s
        uuid = UUID.new(id)
        raise ArgumentError.new("the id has to be written as #{uuid}") unless uuid.to_s == id
        rows << read_credential(uuid, rs)
      rescue ex
        rows << UnreadableRow.new(id.to_s, CRE.explain(ex))
      end
      rows
    end
  end

  abstract class VersionsRepo
    abstract def insert(v : Domain::CredentialVersion) : Nil
    abstract def find(id : UUID) : Domain::CredentialVersion?
    abstract def for_credential(credential_id : UUID) : Array(Domain::CredentialVersion)
    abstract def revoke(id : UUID, at : Time = Time.utc) : Nil
  end

  abstract class RotationsRepo
    IN_FLIGHT = "state NOT IN (#{TERMINAL_STATES.map { |state| "'#{state}'" }.join(",")})"

    # Returns false, and inserts nothing, while the credential has a rotation in flight. The check
    # is part of the insert, because another process may be starting a rotation at the same moment.
    abstract def insert(rotation : RotationRecord) : Bool
    abstract def update_state(id : UUID, state : RotationState, error : String? = nil) : Nil
    abstract def in_flight : Array(RotationRecord)
    abstract def completed_since(time : Time) : Int32
  end

  abstract class AuditRepo
    # Runs the block in one transaction that keeps every other writer out, in this process and in
    # others, and yields a repo bound to it. Anything that reads the end of the log and then
    # writes behind it has to go through here, or two writers link to the same entry. The block
    # must not leave through return or break, because that would leave the transaction open.
    abstract def exclusively(& : AuditRepo -> _)

    abstract def append(entry : AuditEntry) : Nil
    abstract def count : Int64
    abstract def latest_hash : Bytes
    abstract def latest_seq : Int64

    # Has to count the entries at the end of the log only, and only those in a row: an earlier ratchet
    # may have used the same version.
    abstract def rows_under_key(version : Int32) : Int32

    def newest : AuditEntry?
      seq = latest_seq
      range(seq, seq).first?
    end

    abstract def range(start_seq : Int64, end_seq : Int64) : Array(AuditEntry)
    abstract def each_in_range(start_seq : Int64, end_seq : Int64, &block : AuditEntry ->) : Nil

    abstract def for_target(target_id : UUID, limit : Int32) : Array(AuditEntry)
    abstract def of_type(event_type : String, limit : Int32) : Array(AuditEntry)
    abstract def insert_batch(batch : AuditBatch) : Nil
    abstract def last_batch : AuditBatch?
    abstract def all_batches : Array(AuditBatch)
  end
end
