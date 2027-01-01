# ===================
# ©AngelaMos | 2026
# audit_log.cr
# ===================

require "log"
require "uuid"
require "./batch_chain"
require "./canonical"
require "./hash_chain"
require "./hmac_ratchet"
require "./signing"
require "../persistence/persistence"
require "../persistence/repos"

module CRE::Audit
  # AuditLog is the append-only, tamper-evident write API used by the
  # AuditSubscriber. Verification is split across three layers, each
  # callable independently:
  #
  #   verify_hash_chain         SHA-256 chain over (prev_hash || record),
  #                             and every plain column against its record
  #   verify_hmac_ratchet       HMAC-SHA256 of every content_hash, with
  #                             the ratcheting key replayed from the
  #                             initial seed
  #   batch_problem             Ed25519-signed Merkle-root batches
  #
  # Together they answer 'has this log been mutated since it was written':
  #   - hash chain catches a row that was edited, replaced or taken out of
  #     the middle, unless every hash behind it was recomputed,
  #   - HMAC ratchet catches edits an attacker who recomputed hashes might
  #     have made (they don't have the seed key),
  #   - Merkle batches give an external auditor an O(1) commitment to a
  #     range of entries that they can verify offline with a public key.
  class AuditLog
    Log = ::Log.for("cre.audit")

    FIRST_KEY_VERSION =    1
    RATCHET_EVERY     = 1024

    @seed : Bytes

    def initialize(
      @persistence : Persistence::Persistence,
      seed : Bytes,
      @hmac_version : Int32 = FIRST_KEY_VERSION,
      @ratchet_every : Int32 = RATCHET_EVERY,
    )
      raise ArgumentError.new("seed key must be 32 bytes") unless seed.size == 32
      @seed = seed.dup
    end

    # The previous hash and the ratchet position come from the stored entries, never from memory:
    # another process may have appended since this one last did.
    def append(event_type : String, actor : String, target_id : UUID?, payload : Hash) : Persistence::AuditEntry
      @persistence.audit.exclusively do |audit|
        event_id = UUID.random
        occurred_at = now
        record = Canonical.build(event_id, occurred_at, event_type, actor, target_id, payload)
        prev_hash = audit.latest_hash
        content_hash = HashChain.next_hash(prev_hash, record.to_slice)
        ratchet = ratchet_after(audit)
        hmac = ratchet.sign(content_hash)

        entry = Persistence::AuditEntry.new(
          seq: 0_i64,
          event_id: event_id,
          occurred_at: occurred_at,
          event_type: event_type,
          actor: actor,
          target_id: target_id,
          payload: record,
          prev_hash: prev_hash,
          content_hash: content_hash,
          hmac: hmac,
          hmac_key_version: ratchet.version,
        )
        audit.append(entry)
        entry
      end
    end

    def verify_chain : Bool
      verify_hash_chain && verify_hmac_ratchet(@seed)
    end

    # seq may have gaps, because Postgres burns a sequence value for every insert that is rolled
    # back. A missing entry shows up as a broken link instead.
    def verify_hash_chain : Bool
      entries = all_entries
      return false unless entries.all? { |entry| Canonical.covers?(entry) }
      pairs = entries.map { |entry| {entry.prev_hash, entry.content_hash} }
      HashChain.verify(pairs, entries.map(&.payload.to_slice))
    end

    # An entry may stay on the current key, move to the next one, or start over at version 1.
    # Starting over happens when a writer begins a new ratchet, under the same seed or a later
    # one, so previous_seeds has to be in the order the seeds were used.
    def verify_hmac_ratchet(seed_key : Bytes, previous_seeds : Array(Bytes) = [] of Bytes) : Bool
      seeds = previous_seeds + [seed_key]
      raise ArgumentError.new("seed key must be 32 bytes") unless seeds.all? { |seed| seed.size == 32 }

      ratchet = nil
      all_entries.each do |entry|
        next if ratchet && ratchet.accepts?(entry.hmac_key_version, entry.content_hash, entry.hmac)
        ratchet = start_over(seeds, entry)
        return false if ratchet.nil?
      end
      true
    end

    def batch_problem(verifiers : Array(Signing::Ed25519Verifier)) : String?
      problem, _ = BatchChain.check(@persistence.audit.all_batches, @persistence.audit.latest_seq, verifiers) do |start_seq, end_seq|
        @persistence.audit.range(start_seq, end_seq).map(&.content_hash)
      end
      problem
    end

    def ratchet_version : Int32
      @persistence.audit.newest.try(&.hmac_key_version) || @hmac_version
    end

    # Postgres keeps microseconds and rounds the rest, so the time is cut to what it can return.
    private def now : Time
      time = Time.utc
      time - (time.nanosecond % 1000).nanoseconds
    end

    private def ratchet_after(audit : Persistence::AuditRepo) : HmacRatchet
      if newest = audit.newest
        version = newest.hmac_key_version
        ratchet = HmacRatchet.resume(@seed, version, audit.rows_under_key(version), @ratchet_every)
        return ratchet if ratchet.accepts?(version, newest.content_hash, newest.hmac)
        Log.warn { "the newest entry does not verify under the current HMAC key, so a new ratchet starts; the key it replaces is needed to verify the older entries" }
      end
      HmacRatchet.new(@seed, @hmac_version, @ratchet_every)
    end

    # Drops every seed the entry does not verify under, so a seed that was replaced cannot come back.
    private def start_over(seeds : Array(Bytes), entry : Persistence::AuditEntry) : HmacRatchet?
      while seed = seeds.first?
        ratchet = HmacRatchet.new(seed, FIRST_KEY_VERSION, @ratchet_every)
        return ratchet if entry.hmac_key_version == FIRST_KEY_VERSION &&
                          ratchet.accepts?(entry.hmac_key_version, entry.content_hash, entry.hmac)
        seeds.shift
      end
    end

    private def all_entries : Array(Persistence::AuditEntry)
      @persistence.audit.range(1_i64, @persistence.audit.latest_seq)
    end
  end
end
