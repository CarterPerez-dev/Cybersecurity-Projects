# ===================
# ©AngelaMos | 2026
# audit_log.cr
#
# Append-only audit log, and the checks of its three layers
#
# append links an entry to the one before by hash and signs that hash with the
# HMAC ratchet. It reads both positions from the stored entries while it holds
# the log, because another process may have appended in the meantime. Whoever
# can add rows also chooses the key version in them, so append believes only one
# that a log of this length can have reached. An entry is dated with the time of
# its event, which may have waited. The hash chain shows an entry that was
# changed or taken out of the middle, the ratchet shows hashes that somebody
# recomputed without the seed, and the signed batches need only a public key to
# check. Seeds and public keys that were replaced have to be passed in the order
# in which they were used.
#
# Key exports:
#   AuditLog - append, verify_hash_chain, verify_hmac_ratchet, batch_problem
#
# Connects to:
#   canonical.cr, hash_chain.cr, hmac_ratchet.cr - make and check an entry
#   batch_chain.cr - checks the signed batches
#   audit_subscriber.cr, secret.cr - append to the log
#   audit.cr - runs the checks for 'cre audit verify'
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
  class AuditLog
    Log = ::Log.for("cre.audit")

    FIRST_KEY_VERSION =    1
    RATCHET_EVERY     = 1024

    @seed : Bytes
    @key : Bytes
    @key_version : Int32

    def initialize(
      @persistence : Persistence::Persistence,
      seed : Bytes,
      @hmac_version : Int32 = FIRST_KEY_VERSION,
      @ratchet_every : Int32 = RATCHET_EVERY,
    )
      raise ArgumentError.new("seed key must be 32 bytes") unless seed.size == 32
      @seed = seed.dup
      @key = @seed
      @key_version = FIRST_KEY_VERSION
    end

    def append(event_type : String, actor : String, target_id : UUID?, payload : Hash, occurred_at : Time = Time.utc) : Persistence::AuditEntry
      occurred_at = as_stored(occurred_at)
      @persistence.audit.exclusively do |audit|
        event_id = UUID.random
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

    def verify_hash_chain : Bool
      entries = all_entries
      return false unless entries.all? { |entry| Canonical.covers?(entry) }
      pairs = entries.map { |entry| {entry.prev_hash, entry.content_hash} }
      HashChain.verify(pairs, entries.map(&.payload.to_slice))
    end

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

    private def as_stored(time : Time) : Time
      time - (time.nanosecond % 1000).nanoseconds
    end

    private def ratchet_after(audit : Persistence::AuditRepo) : HmacRatchet
      if newest = audit.newest
        version = newest.hmac_key_version
        if key = key_at(version, audit)
          ratchet = HmacRatchet.new(key, version, @ratchet_every, audit.rows_under_key(version))
          return ratchet if ratchet.accepts?(version, newest.content_hash, newest.hmac)
        end
        Log.warn { "the newest entry does not verify under the current HMAC key, so a new ratchet starts; the key it replaces is needed to verify the older entries" }
      end
      HmacRatchet.new(@seed, @hmac_version, @ratchet_every)
    end

    private def key_at(version : Int32, audit : Persistence::AuditRepo) : Bytes?
      return @key if version == @key_version
      return if version < FIRST_KEY_VERSION || (version - FIRST_KEY_VERSION).to_i64 * @ratchet_every > audit.count
      @key_version = version
      @key = HmacRatchet.key_at(version, @seed)
    end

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
