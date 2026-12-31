# ===================
# ©AngelaMos | 2026
# batch_sealer.cr
#
# Seals new audit entries into a Merkle batch that is signed with Ed25519
#
# seal_pending covers everything behind the last batch. Each seal is recorded in
# the log as well, so it does nothing as long as the new entries are only such
# records, or an idle daemon would go on sealing for ever. The signature covers
# the range and the root, but not the number of the signing key.
#
# Key exports:
#   BatchSealer - seal_pending, and pack_message with the bytes to sign
#   SEAL_RECORD - event type under which audit_subscriber.cr records a seal
#
# Connects to:
#   merkle.cr, signing.cr - compute the root and sign it
#   batch_sealer_scheduler.cr - calls seal_pending
#   batch_chain.cr - checks the batches
# ===================

require "log"
require "uuid"
require "./merkle"
require "./signing"
require "../persistence/persistence"
require "../persistence/repos"

module CRE::Audit
  class BatchSealer
    Log = ::Log.for("cre.batch_sealer")

    FIRST_KEY_VERSION = 1

    SEAL_RECORD = "audit.batch.sealed"

    def initialize(
      @persistence : Persistence::Persistence,
      @signer : Signing::Ed25519Signer,
    )
    end

    def seal_pending : Persistence::AuditBatch?
      @persistence.audit.exclusively do |audit|
        previous = audit.last_batch
        start_seq = previous ? previous.end_seq + 1 : 1_i64
        end_seq = audit.latest_seq
        entries = audit.range(start_seq, end_seq)
        next if entries.all?(&.event_type.==(SEAL_RECORD))

        root = Merkle.root(entries.map(&.content_hash))
        batch = Persistence::AuditBatch.new(
          id: UUID.random,
          start_seq: start_seq,
          end_seq: end_seq,
          merkle_root: root,
          signature: @signer.sign(BatchSealer.pack_message(start_seq, end_seq, root)),
          signing_key_version: key_version_after(previous),
          sealed_at: Time.utc,
        )
        audit.insert_batch(batch)
        batch
      end
    end

    def self.pack_message(start_seq : Int64, end_seq : Int64, root : Bytes) : Bytes
      io = IO::Memory.new
      io.write_bytes(start_seq, IO::ByteFormat::BigEndian)
      io.write_bytes(end_seq, IO::ByteFormat::BigEndian)
      io.write(root)
      io.to_slice
    end

    private def key_version_after(previous : Persistence::AuditBatch?) : Int32
      return FIRST_KEY_VERSION if previous.nil?

      message = BatchSealer.pack_message(previous.start_seq, previous.end_seq, previous.merkle_root)
      same_key = Signing::Ed25519Verifier.new(@signer.public_key).verify(message, previous.signature)
      return previous.signing_key_version if same_key

      Log.warn { "the last batch does not verify under the current signing key, so this one counts as signed with key #{previous.signing_key_version + 1}; checking the log takes the public key of each" }
      previous.signing_key_version + 1
    end
  end
end
