# ===================
# ©AngelaMos | 2026
# audit_repo.cr
#
# The audit log in SQLite: entries, and the signed batches over them
#
# exclusively starts with BEGIN IMMEDIATE, which takes the write lock before the
# first read, so no other process writes until the transaction ends. SQLite is
# used through a single connection, so the block has to work with the repo that
# it gets: any other query waits for that connection and times out.
#
# Connects to:
#   repos.cr - AuditRepo, the contract of these methods
#   sqlite_persistence.cr - creates it
#   migrations.cr (sqlite) - has the tables and the triggers on them
#   audit_log.cr, batch_sealer.cr - write in the block of exclusively
# ===================

require "db"
require "uuid"
require "../repos"

module CRE::Persistence::Sqlite
  class AuditRepo < CRE::Persistence::AuditRepo
    GENESIS_HASH = Bytes.new(32, 0_u8)

    SELECT_ENTRY_COLS = "seq, event_id, occurred_at, event_type, actor, target_id, payload, prev_hash, content_hash, hmac, hmac_key_version"
    SELECT_BATCH_COLS = "id, start_seq, end_seq, merkle_root, signature, signing_key_version, sealed_at"

    def initialize(@db : DB::Database | DB::Connection)
    end

    def exclusively(& : AuditRepo -> T) : T forall T
      @db.as(DB::Database).using_connection do |connection|
        connection.exec("BEGIN IMMEDIATE")
        begin
          result = yield AuditRepo.new(connection)
          connection.exec("COMMIT")
          result
        rescue ex
          connection.exec("ROLLBACK") rescue nil
          raise ex
        end
      end
    end

    def append(entry : AuditEntry) : Nil
      @db.exec(
        "INSERT INTO audit_events (event_id, occurred_at, event_type, actor, target_id, payload, prev_hash, content_hash, hmac, hmac_key_version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        entry.event_id.to_s, entry.occurred_at.to_rfc3339(fraction_digits: 6),
        entry.event_type, entry.actor,
        entry.target_id.try(&.to_s),
        entry.payload,
        entry.prev_hash, entry.content_hash, entry.hmac,
        entry.hmac_key_version,
      )
    end

    def count : Int64
      @db.query_one("SELECT count(*) FROM audit_events", as: Int64)
    end

    def rows_under_key(version : Int32) : Int32
      @db.query_one(
        "SELECT count(*) FROM audit_events WHERE seq > COALESCE((SELECT seq FROM audit_events WHERE hmac_key_version <> ? ORDER BY seq DESC LIMIT 1), 0)",
        version,
        as: Int64,
      ).to_i32
    end

    def latest_hash : Bytes
      result = @db.query_one?(
        "SELECT content_hash FROM audit_events ORDER BY seq DESC LIMIT 1",
        as: Bytes,
      )
      result || GENESIS_HASH
    end

    def latest_seq : Int64
      result = @db.query_one?(
        "SELECT seq FROM audit_events ORDER BY seq DESC LIMIT 1",
        as: Int64,
      )
      result || 0_i64
    end

    def range(start_seq : Int64, end_seq : Int64) : Array(AuditEntry)
      @db.query_all(
        "SELECT #{SELECT_ENTRY_COLS} FROM audit_events WHERE seq >= ? AND seq <= ? ORDER BY seq ASC",
        start_seq, end_seq,
        as: {Int64, String, String, String, String, String?, String, Bytes, Bytes, Bytes, Int32},
      ).map { |row| row_to_entry(row) }
    end

    def each_in_range(start_seq : Int64, end_seq : Int64, &block : AuditEntry ->) : Nil
      @db.query(
        "SELECT #{SELECT_ENTRY_COLS} FROM audit_events WHERE seq >= ? AND seq <= ? ORDER BY seq ASC",
        start_seq, end_seq,
      ) do |rs|
        rs.each do
          entry = AuditEntry.new(
            seq: rs.read(Int64),
            event_id: UUID.new(rs.read(String)),
            occurred_at: Time.parse_rfc3339(rs.read(String)),
            event_type: rs.read(String),
            actor: rs.read(String),
            target_id: rs.read(String?).try { |s| UUID.new(s) },
            payload: rs.read(String),
            prev_hash: rs.read(Bytes),
            content_hash: rs.read(Bytes),
            hmac: rs.read(Bytes),
            hmac_key_version: rs.read(Int32),
          )
          block.call(entry)
        end
      end
    end

    def for_target(target_id : UUID, limit : Int32) : Array(AuditEntry)
      @db.query_all(
        "SELECT #{SELECT_ENTRY_COLS} FROM audit_events WHERE target_id = ? ORDER BY seq DESC LIMIT ?",
        target_id.to_s, limit,
        as: {Int64, String, String, String, String, String?, String, Bytes, Bytes, Bytes, Int32},
      ).map { |row| row_to_entry(row) }
    end

    def of_type(event_type : String, limit : Int32) : Array(AuditEntry)
      @db.query_all(
        "SELECT #{SELECT_ENTRY_COLS} FROM audit_events WHERE event_type = ? ORDER BY seq DESC LIMIT ?",
        event_type, limit,
        as: {Int64, String, String, String, String, String?, String, Bytes, Bytes, Bytes, Int32},
      ).map { |row| row_to_entry(row) }
    end

    def insert_batch(batch : AuditBatch) : Nil
      @db.exec(
        "INSERT INTO audit_batches (id, start_seq, end_seq, merkle_root, signature, signing_key_version, sealed_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        batch.id.to_s, batch.start_seq, batch.end_seq,
        batch.merkle_root, batch.signature,
        batch.signing_key_version, batch.sealed_at.to_rfc3339,
      )
    end

    def last_batch : AuditBatch?
      @db.query_one?(
        "SELECT #{SELECT_BATCH_COLS} FROM audit_batches ORDER BY end_seq DESC LIMIT 1",
        as: {String, Int64, Int64, Bytes, Bytes, Int32, String},
      ).try { |row| row_to_batch(row) }
    end

    def all_batches : Array(AuditBatch)
      @db.query_all(
        "SELECT #{SELECT_BATCH_COLS} FROM audit_batches ORDER BY start_seq ASC",
        as: {String, Int64, Int64, Bytes, Bytes, Int32, String},
      ).map { |row| row_to_batch(row) }
    end

    private def row_to_entry(row) : AuditEntry
      AuditEntry.new(
        seq: row[0],
        event_id: UUID.new(row[1]),
        occurred_at: Time.parse_rfc3339(row[2]),
        event_type: row[3],
        actor: row[4],
        target_id: row[5].try { |s| UUID.new(s) },
        payload: row[6],
        prev_hash: row[7],
        content_hash: row[8],
        hmac: row[9],
        hmac_key_version: row[10],
      )
    end

    private def row_to_batch(row) : AuditBatch
      AuditBatch.new(
        id: UUID.new(row[0]),
        start_seq: row[1],
        end_seq: row[2],
        merkle_root: row[3],
        signature: row[4],
        signing_key_version: row[5],
        sealed_at: Time.parse_rfc3339(row[6]),
      )
    end
  end
end
