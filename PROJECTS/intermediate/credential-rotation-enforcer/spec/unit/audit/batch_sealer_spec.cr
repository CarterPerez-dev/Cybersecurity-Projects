# ===================
# ©AngelaMos | 2026
# batch_sealer_spec.cr
#
# Tests for sealing audit entries into signed batches
#
# Tests:
#   A batch has the range, the root and a signature that verifies
#   The signed bytes are the range in big endian and the root behind it
#   Without new entries there is no batch, and a batch has only new entries
#   A second sealer is locked out while a batch is being signed
#   A new signing key raises the number of the key and logs a warning
#
# Connects to:
#   batch_sealer.cr - the code under test
#   signing.cr - signs, and verifies the result
#   other_writer.cr - tries to write while InterruptedSigner signs
# ===================

require "log/spec"
require "../../spec_helper"
require "../../support/other_writer"
require "../../../src/cre/audit/audit_log"
require "../../../src/cre/audit/batch_sealer"
require "../../../src/cre/audit/signing"
require "../../../src/cre/persistence/sqlite/sqlite_persistence"

private SIGNER = CRE::Audit::Signing::Ed25519Signer.new(Bytes.new(32, 3_u8))

private class InterruptedSigner < CRE::Audit::Signing::Ed25519Signer
  def initialize(private_key : Bytes, @other : OtherWriter)
    super(private_key)
  end

  def sign(message : Bytes) : Bytes
    @other.write
    super
  end
end

describe CRE::Audit::BatchSealer do
  it "seals pending audit events into a signed Merkle batch" do
    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
    persist.migrate!

    log = CRE::Audit::AuditLog.new(persist, Bytes.new(32, 0_u8), 1, 1024)
    log.append("a", "s", nil, {"i" => "1"})
    log.append("b", "s", nil, {"i" => "2"})
    log.append("c", "s", nil, {"i" => "3"})

    batch = CRE::Audit::BatchSealer.new(persist, SIGNER).seal_pending.not_nil!
    batch.start_seq.should eq 1_i64
    batch.end_seq.should eq 3_i64
    batch.signing_key_version.should eq 1
    batch.merkle_root.size.should eq 32
    batch.signature.size.should eq 64

    verifier = CRE::Audit::Signing::Ed25519Verifier.new(SIGNER.public_key)
    msg = CRE::Audit::BatchSealer.pack_message(batch.start_seq, batch.end_seq, batch.merkle_root)
    verifier.verify(msg, batch.signature).should be_true

    persist.audit.last_batch.should eq batch.copy_with(sealed_at: batch.sealed_at.at_beginning_of_second)
  ensure
    persist.try(&.close)
  end

  it "signs the range in big endian with the root behind it, as every stored batch was" do
    root = Bytes.new(32, &.to_u8)
    message = CRE::Audit::BatchSealer.pack_message(0x0102_i64, 0x0304050607_i64, root)
    message.hexstring.should eq "0000000000000102" + "0000000304050607" + root.hexstring
  end

  it "returns nil when nothing pending" do
    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
    persist.migrate!

    CRE::Audit::BatchSealer.new(persist, SIGNER).seal_pending.should be_nil
  ensure
    persist.try(&.close)
  end

  it "subsequent seal covers only new events" do
    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
    persist.migrate!
    log = CRE::Audit::AuditLog.new(persist, Bytes.new(32, 0_u8), 1, 1024)
    sealer = CRE::Audit::BatchSealer.new(persist, SIGNER)

    log.append("a", "s", nil, {"i" => "1"})
    log.append("b", "s", nil, {"i" => "2"})
    sealer.seal_pending.not_nil!.end_seq.should eq 2_i64

    log.append("c", "s", nil, {"i" => "3"})
    second = sealer.seal_pending.not_nil!
    second.start_seq.should eq 3_i64
    second.end_seq.should eq 3_i64
  ensure
    persist.try(&.close)
  end

  it "keeps a second sealer from covering the same events" do
    path = File.tempname("cre_seal_lock_", ".db")
    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(path)
    persist.migrate!
    CRE::Audit::AuditLog.new(persist, Bytes.new(32, 0_u8)).append("a", "s", nil, {"i" => "1"})

    other = OtherWriter.new(path)
    CRE::Audit::BatchSealer.new(persist, InterruptedSigner.new(Bytes.new(32, 3_u8), other)).seal_pending

    other.error.should eq "database is locked"
    persist.audit.last_batch.not_nil!.end_seq.should eq 1_i64
  ensure
    persist.try(&.close)
    File.delete?(path) if path
  end

  it "counts the signing keys of a log, and says so when it sees a new one" do
    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
    persist.migrate!
    log = CRE::Audit::AuditLog.new(persist, Bytes.new(32, 0_u8))
    seal = ->(key : UInt8) do
      log.append("a", "s", nil, {"k" => "v"})
      CRE::Audit::BatchSealer.new(persist, CRE::Audit::Signing::Ed25519Signer.new(Bytes.new(32, key))).seal_pending
    end

    logged = Log.capture("cre.batch_sealer") { {3_u8, 3_u8, 4_u8, 4_u8}.each { |key| seal.call(key) } }

    persist.audit.all_batches.map(&.signing_key_version).should eq [1, 1, 2, 2]
    logged.check(:warn, /signed with key 2/)
    logged.empty
  ensure
    persist.try(&.close)
  end
end
