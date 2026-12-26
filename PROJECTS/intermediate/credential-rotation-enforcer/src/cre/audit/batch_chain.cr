# ===================
# ©AngelaMos | 2026
# batch_chain.cr
# ===================

require "./batch_sealer"
require "./merkle"
require "./signing"
require "../crypto/random"
require "../persistence/repos"

module CRE::Audit
  # The signed batches have to cover a log from its first entry on, each one starting where the one
  # before it ends. Checking only the batches that are there would let somebody delete the one that
  # contradicts a changed entry.
  module BatchChain
    # Returns the first problem, or nil when there is none, and the keys that may sign what comes
    # after the batches. The block gets a range of seq and has to return the content hashes of the
    # entries in it.
    #
    # The verifiers have to be in the order in which their keys were used. Once a batch needs a later
    # key, the ones before it do not count any more, so that a replaced key cannot sign new batches.
    # Without a verifier the signatures are not checked, and a log that was never sealed is accepted.
    def self.check(batches : Array(Persistence::AuditBatch), last_seq : Int64, verifiers : Array(Signing::Ed25519Verifier), & : Int64, Int64 -> Array(Bytes)) : {String?, Array(Signing::Ed25519Verifier)}
      keys = verifiers
      return {"no signed batch covers this log", keys} if batches.empty? && last_seq > 0 && !verifiers.empty?

      next_seq = 1_i64
      batches.each do |batch|
        range = "[#{batch.start_seq}..#{batch.end_seq}]"
        return {"expected a batch from seq #{next_seq} on, found #{range}", keys} if batch.start_seq != next_seq
        return {"the log ends at seq #{last_seq}, before the batch #{range} does", keys} if batch.end_seq > last_seq

        leaves = yield batch.start_seq, batch.end_seq
        return {"root mismatch on #{range}", keys} if leaves.empty? || !CRE::Crypto::Random.constant_time_equal?(Merkle.root(leaves), batch.merkle_root)

        message = BatchSealer.pack_message(batch.start_seq, batch.end_seq, batch.merkle_root)
        usable = keys.skip_while { |key| !key.verify(message, batch.signature) }
        return {"signature invalid on #{range}, which names signing key #{batch.signing_key_version}", keys} if usable.empty? && !verifiers.empty?
        keys = usable
        next_seq = batch.end_seq + 1
      end
      {nil, keys}
    end
  end
end
