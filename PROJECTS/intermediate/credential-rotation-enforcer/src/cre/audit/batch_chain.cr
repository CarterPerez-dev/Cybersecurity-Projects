# ===================
# ©AngelaMos | 2026
# batch_chain.cr
#
# Check that the signed batches cover the audit log without a gap
#
# Each batch has to start right behind the one before it, the first one at seq
# 1. Checking only the batches that are there would let somebody delete the one
# that contradicts a changed entry. Entries behind the last batch are accepted,
# they wait for the next one. The public keys have to be in the order in which
# they were used: once a batch needs a later key, the earlier ones no longer
# count, so a replaced key cannot sign new batches. Without a public key no
# signature is checked, and a log that was never sealed passes.
#
# Key exports:
#   BatchChain.check - the first problem, and the keys that still count
#
# Connects to:
#   batch_sealer.cr - pack_message gives the bytes that a batch signs
#   merkle.cr - computes each root again
#   audit_log.cr, verify_bundle.cr - check the database or an exported bundle
# ===================

require "./batch_sealer"
require "./merkle"
require "./signing"
require "../crypto/random"
require "../persistence/repos"

module CRE::Audit
  module BatchChain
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
