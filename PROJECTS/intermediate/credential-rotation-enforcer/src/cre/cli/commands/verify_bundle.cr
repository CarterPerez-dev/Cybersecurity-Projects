# ===================
# ©AngelaMos | 2026
# verify_bundle.cr
# ===================

require "base64"
require "compress/zip"
require "json"
require "openssl/digest"
require "../bootstrap"
require "../../audit/batch_chain"
require "../../audit/canonical"
require "../../audit/hash_chain"
require "../../audit/signing"

module CRE::Cli::Commands
  # VerifyBundle reads a compliance evidence ZIP produced by 'cre export'
  # and re-runs every check the bundle's README documents:
  #
  #   1. Per-file SHA-256 vs manifest.json
  #   2. Manifest Ed25519 signature vs a public key from outside the bundle,
  #      and not one that a later batch had already replaced
  #   3. Audit log hash chain reconstruction, and every column vs its record
  #   4. Audit batch Merkle-root + signature reconstruction, and no batch missing
  #
  # The key inside the bundle is never trusted: whoever forges a bundle also
  # chooses that key.
  #
  # Exit codes:
  #   0  - all checks passed
  #   2  - one or more checks failed
  #   64 - usage error
  #   78 - a public key given is not a key
  class VerifyBundle
    alias Verifier = CRE::Audit::Signing::Ed25519Verifier

    USAGE      = "Usage: cre verify-bundle <evidence.zip> [--public-key=PATH] [--integrity-only]"
    MANIFEST   = "manifest.json"
    SIGNATURE  = "manifest.sig"
    PUBLIC_KEY = "public_key.pem"
    AUDIT_LOG  = "audit_log.ndjson"
    BATCHES    = "audit_batches.json"

    def execute(argv : Array(String), io : IO) : Int32
      _help_requested = false
      bundle_path = nil
      public_key_path = nil
      integrity_only = false

      OptionParser.parse(argv) do |parser|
        parser.banner = USAGE
        parser.on("--public-key=PATH", "the exporter's public keys, as 'cre audit public-key' prints them, one per line, oldest first (default: $#{Bootstrap::PUBLIC_KEY_VAR})") { |p| public_key_path = p }
        parser.on("--integrity-only", "check that the bundle is consistent, not who made it") { integrity_only = true }
        parser.on("-h", "--help", "show this help") { _help_requested = true; io.puts parser }
        parser.unknown_args { |args| bundle_path = args.first? }
      end
      return 0 if _help_requested

      if bundle_path.nil?
        io.puts USAGE
        return 64
      end
      bundle = bundle_path.not_nil!

      unless File.exists?(bundle)
        io.puts "bundle not found: #{bundle}"
        return 2
      end

      verifiers = Bootstrap.audit_verifiers(public_key_path)
      if verifiers.empty? && (own = Bootstrap.signer)
        verifiers << Verifier.new(own.public_key)
      end
      verify(bundle, integrity_only ? [] of Verifier : verifiers, integrity_only, io)
    end

    private def verify(path : String, verifiers : Array(Verifier), integrity_only : Bool, io : IO) : Int32
      contents = read_zip(path)
      manifest = contents[MANIFEST]
      entries = read_entries(contents)
      batches = read_batches(contents)
      batch_problem, keys_in_use = CRE::Audit::BatchChain.check(batches, entries.last?.try(&.seq) || 0_i64, verifiers) do |start_seq, end_seq|
        hashes_between(entries, start_seq, end_seq)
      end

      checks = [
        verify_checksums(io, contents, manifest),
        integrity_only || verify_signature(io, contents, manifest, verifiers, keys_in_use),
        verify_hash_chain(io, entries),
        report(io, "Merkle batches", batch_problem.nil?, batch_problem || "#{batches.size}#{", signatures not checked" if verifiers.empty?}"),
      ]
      unless checks.all?
        io.puts "bundle FAILED verification"
        return 2
      end
      io.puts integrity_only ? "bundle is consistent, origin not checked" : "bundle valid"
      0
    rescue ex
      io.puts "bundle FAILED verification: it cannot be read (#{ex.message})"
      2
    end

    private def read_zip(path : String) : Hash(String, String)
      contents = {} of String => String
      Compress::Zip::File.open(path) do |zip|
        zip.entries.each do |entry|
          raise ArgumentError.new("#{entry.filename} is in the ZIP twice") if contents.has_key?(entry.filename)
          contents[entry.filename] = entry.open(&.gets_to_end)
        end
      end
      contents
    end

    private def read_entries(contents : Hash(String, String)) : Array(CRE::Persistence::AuditEntry)
      lines = contents[AUDIT_LOG].lines.reject(&.empty?)
      lines.map do |line|
        row = JSON.parse(line)
        CRE::Persistence::AuditEntry.new(
          seq: row["seq"].as_i64,
          event_id: UUID.new(row["event_id"].as_s),
          occurred_at: Time.parse_rfc3339(row["occurred_at"].as_s),
          event_type: row["event_type"].as_s,
          actor: row["actor"].as_s,
          target_id: row["target_id"].as_s?.try { |id| UUID.new(id) },
          payload: row["payload"].as_s,
          prev_hash: row["prev_hash_hex"].as_s.hexbytes,
          content_hash: row["content_hash_hex"].as_s.hexbytes,
          hmac: row["hmac_hex"].as_s.hexbytes,
          hmac_key_version: row["hmac_key_version"].as_i,
        )
      end
    end

    private def verify_checksums(io : IO, contents : Hash(String, String), manifest : String) : Bool
      listed = JSON.parse(manifest)["files"].as_a.to_h { |file| {file["name"].as_s, file["sha256"].as_s} }
      wrong = listed.reject { |name, expected| contents[name]?.try { |body| sha256_hex(body) } == expected }.keys
      wrong.concat(contents.keys - listed.keys - [MANIFEST, SIGNATURE])
      return report(io, "checksums", true, "#{listed.size} files") if wrong.empty?
      report(io, "checksums", false, "missing, changed or not in the manifest: #{wrong.join(", ")}")
    end

    # Only the manifest vouches for the entries behind the last batch. A key that the batches have
    # already left behind must not sign it, or whoever holds a replaced key could cut those entries off.
    private def verify_signature(io : IO, contents : Hash(String, String), manifest : String, verifiers : Array(Verifier), keys_in_use : Array(Verifier)) : Bool
      encoded = contents[SIGNATURE]?
      return report(io, "manifest signature", false, "the bundle is not signed") if encoded.nil?

      claimed = contents[PUBLIC_KEY]?.try(&.strip) || "none"
      if verifiers.empty?
        return report(io, "manifest signature", false, "no trusted public key, pass --public-key=PATH or set #{Bootstrap::PUBLIC_KEY_VAR}; the bundle names #{claimed}, which proves nothing by itself")
      end
      signature = Base64.decode(encoded.strip)
      index = verifiers.rindex(&.verify(manifest.to_slice, signature))
      return report(io, "manifest signature", false, "not made with a trusted key; the bundle names #{claimed}") if index.nil?

      key, last_key = index + 1, verifiers.size
      first_key_in_use = last_key - keys_in_use.size + 1
      if key < first_key_in_use
        return report(io, "manifest signature", false, "made with key #{key} of #{last_key}, but the last batch already needs key #{first_key_in_use}")
      end
      limit = ", which only counts for a bundle from before key #{key + 1} was in use" if key < last_key
      report(io, "manifest signature", true, "key #{key} of #{last_key}#{limit}")
    end

    private def verify_hash_chain(io : IO, entries : Array(CRE::Persistence::AuditEntry)) : Bool
      link = CRE::Audit::HashChain.genesis
      entries.each do |entry|
        unless entry.prev_hash == link && entry.content_hash == CRE::Audit::HashChain.next_hash(link, entry.payload.to_slice)
          return report(io, "hash chain", false, "broken at seq=#{entry.seq}")
        end
        unless CRE::Audit::Canonical.covers?(entry)
          return report(io, "hash chain", false, "columns differ from the hashed record at seq=#{entry.seq}")
        end
        link = entry.content_hash
      end
      report(io, "hash chain", true, "#{entries.size} entries")
    end

    private def read_batches(contents : Hash(String, String)) : Array(CRE::Persistence::AuditBatch)
      JSON.parse(contents[BATCHES]).as_a.map do |batch|
        CRE::Persistence::AuditBatch.new(
          id: UUID.new(batch["id"].as_s),
          start_seq: batch["start_seq"].as_i64,
          end_seq: batch["end_seq"].as_i64,
          merkle_root: batch["merkle_root_hex"].as_s.hexbytes,
          signature: batch["signature_hex"].as_s.hexbytes,
          signing_key_version: batch["signing_key_version"].as_i,
          sealed_at: Time.parse_rfc3339(batch["sealed_at"].as_s),
        )
      end
    end

    # seq has gaps, so a batch covers whatever entries fall in its range.
    private def hashes_between(entries : Array(CRE::Persistence::AuditEntry), start_seq : Int64, end_seq : Int64) : Array(Bytes)
      first = entries.bsearch_index { |entry, _| entry.seq >= start_seq } || entries.size
      behind = entries.bsearch_index { |entry, _| entry.seq > end_seq } || entries.size
      first < behind ? entries[first...behind].map(&.content_hash) : [] of Bytes
    end

    private def report(io : IO, label : String, ok : Bool, detail : String? = nil) : Bool
      io.puts "  #{label}: #{ok ? "OK" : "FAILED"}#{" (#{detail})" if detail}"
      ok
    end

    private def sha256_hex(content : String) : String
      d = OpenSSL::Digest.new("SHA256")
      d.update(content)
      d.hexfinal
    end
  end
end
