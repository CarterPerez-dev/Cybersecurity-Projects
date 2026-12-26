# ===================
# ©AngelaMos | 2026
# bundle.cr
# ===================

require "base64"
require "compress/zip"
require "json"
require "openssl/digest"
require "../persistence/persistence"
require "../persistence/repos"
require "../audit/canonical"
require "../audit/signing"
require "./control_mapping"

module CRE::Compliance
  # Bundle assembles an evidence ZIP that an auditor can verify offline.
  # Layout:
  #   evidence.zip/
  #     README.md                  - what's in here, how to verify
  #     manifest.json              - file checksums
  #     manifest.sig               - Ed25519 signature of manifest.json
  #     audit_log.ndjson           - raw audit events with hash-chain fields
  #     audit_batches.json         - signed Merkle batch roots over the period
  #     public_key.pem             - Ed25519 public key (32 hex bytes)
  #     control_mapping.json       - event_type -> framework controls
  class Bundle
    record FileEntry, name : String, sha256_hex : String, size : Int32

    def initialize(
      @persistence : Persistence::Persistence,
      @framework : String,
      @signer : Audit::Signing::Ed25519Signer? = nil,
    )
    end

    def write(path : String) : Nil
      # The batches are read before the log. A daemon may seal in between, and a batch over entries
      # that the log does not have yet would make the bundle fail verification.
      files = {
        "audit_batches.json"   => build_audit_batches_json,
        "audit_log.ndjson"     => build_audit_log_ndjson,
        "control_mapping.json" => build_control_mapping_json,
        "README.md"            => build_readme,
      }
      signer = @signer
      files["public_key.pem"] = signer.public_key.hexstring if signer

      # Has to be built from every other file: whatever the manifest leaves out is not signed.
      manifest = build_manifest(files.map { |name, content| FileEntry.new(name, sha256_hex(content), content.bytesize) })
      files["manifest.json"] = manifest
      files["manifest.sig"] = Base64.encode(signer.sign(manifest.to_slice)) if signer

      File.open(path, "w") do |fp|
        Compress::Zip::Writer.open(fp) do |zip|
          files.each { |name, content| zip.add(name, content) }
        end
      end
    end

    private def build_audit_log_ndjson : String
      latest = @persistence.audit.latest_seq
      return "" if latest == 0
      io = IO::Memory.new
      @persistence.audit.each_in_range(1_i64, latest) do |entry|
        row = {
          "seq"              => entry.seq,
          "event_id"         => entry.event_id.to_s,
          "occurred_at"      => Audit::Canonical.timestamp(entry.occurred_at),
          "event_type"       => entry.event_type,
          "actor"            => entry.actor,
          "target_id"        => entry.target_id.try(&.to_s),
          "payload"          => entry.payload,
          "prev_hash_hex"    => entry.prev_hash.hexstring,
          "content_hash_hex" => entry.content_hash.hexstring,
          "hmac_hex"         => entry.hmac.hexstring,
          "hmac_key_version" => entry.hmac_key_version,
        }
        row.to_json(io)
        io << '\n'
      end
      io.to_s
    end

    private def build_audit_batches_json : String
      batches = @persistence.audit.all_batches
      return "[]" if batches.empty?
      rows = batches.map do |b|
        {
          "id"                  => b.id.to_s,
          "start_seq"           => b.start_seq,
          "end_seq"             => b.end_seq,
          "merkle_root_hex"     => b.merkle_root.hexstring,
          "signature_hex"       => b.signature.hexstring,
          "signing_key_version" => b.signing_key_version,
          "sealed_at"           => b.sealed_at.to_rfc3339,
        }
      end
      rows.to_json
    end

    private def build_control_mapping_json : String
      ControlMapping.for(@framework).to_json
    end

    private def build_manifest(entries : Array(FileEntry)) : String
      {
        "framework" => @framework,
        "generated" => Time.utc.to_rfc3339,
        "files"     => entries.map { |e| {"name" => e.name, "sha256" => e.sha256_hex, "size" => e.size} },
      }.to_json
    end

    private def build_readme : String
      <<-MD
      Credential Rotation Enforcer - Compliance Evidence Bundle

      Framework: #{@framework}
      Generated: #{Time.utc.to_rfc3339}
      Signed:    #{@signer ? "yes" : "no"}

      Contents:
        - audit_log.ndjson      raw audit events with hash-chain fields
        - audit_batches.json    signed Merkle batches over the period
        - control_mapping.json  event_type -> framework controls
        - public_key.pem        Ed25519 public key (32 hex bytes, if signed)
        - manifest.json         SHA-256 checksum of every other file
        - manifest.sig          Ed25519 signature of manifest.json (if signed)

      Which key to trust:
        Do not trust public_key.pem because it is in here. Whoever forges a
        bundle also chooses that key. Get the key from the operator over
        another channel (they print it with 'cre audit public-key') and use
        it below. If they have ever changed it, you need every key they used,
        oldest first and one per line.

      Verification:
        cre verify-bundle <this-zip> --public-key=<file with the operator's key>

      Manual verification:
        1. Recompute SHA-256 of every file listed in manifest.json and compare.
        2. Verify manifest.sig over manifest.json with the operator's key. If
           they gave you several, it has to be the one that the last batch in
           step 5 needs, or a later one. Ask them when they changed the key: a
           bundle made after that but signed with the old key is a forgery.
        3. Walk audit_log.ndjson and recompute the hash chain. Each
           content_hash is SHA256(prev_hash || payload), where payload is the
           record exactly as written in the row, each prev_hash is the
           content_hash of the row before, and the first one is 32 zero bytes.
        4. Compare event_id, occurred_at, event_type, actor and target_id of
           each row with the same fields inside its payload. A payload without
           a "format" field has no event_id and occurred_at to compare.
        5. For each row in audit_batches.json, recompute the Merkle root over
           the content_hashes whose seq is in [start_seq, end_seq] and verify
           signature_hex with the operator's key. From the batch on that needs
           a later key of theirs, the ones before it do not count any more.
        6. Check that the first batch starts at seq 1 and that each of the
           others starts right after the end_seq of the one before. A gap
           means that a batch was deleted.
      MD
    end

    private def sha256_hex(content : String) : String
      d = OpenSSL::Digest.new("SHA256")
      d.update(content)
      d.hexfinal
    end
  end
end
