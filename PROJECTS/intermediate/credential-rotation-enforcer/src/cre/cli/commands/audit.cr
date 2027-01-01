# ===================
# ©AngelaMos | 2026
# audit.cr
#
# 'cre audit verify' and 'cre audit public-key'
#
# verify checks the hash chain and the HMAC ratchet. With a public key it also
# checks the signed batches and prints how far they reach, because entries cut
# off the end leave no trace: only a copy of that line, kept outside the
# database, can show later that the log once went further. Everything is printed
# at the end, because the log is read again if the database has changed
# meanwhile. The exit code is 2 when a check fails, and for an empty log unless
# --allow-empty is given.
#
# Connects to:
#   audit_log.cr - has the checks
#   bootstrap.cr - reads the keys and opens the database
#   cli.cr - runs it
# ===================

require "../../audit/audit_log"
require "../../audit/signing"
require "../arguments"
require "../bootstrap"

module CRE::Cli::Commands
  class Audit
    USAGE = <<-USAGE
    Usage: cre audit verify [--db=URL] [--public-key=PATH] [--allow-empty]
           cre audit public-key

    verify checks the audit log in three layers:
      - hash chain   (always)
      - HMAC ratchet (always; requires CRE_HMAC_KEY_HEX, and the seeds it
        replaced in CRE_HMAC_KEY_HEX_PREVIOUS, oldest first)
      - Merkle batch signatures (when --public-key=PATH or
        CRE_AUDIT_PUBLIC_KEY_HEX is set). If the signing key was ever changed,
        they have to hold every public key, oldest first: one per line in the
        file, separated by commas in the variable
    An empty log fails unless --allow-empty is given.

    public-key prints the public half of CRE_SIGNING_KEY_HEX, for
    --public-key here and in 'cre verify-bundle'.
    USAGE

    def execute(argv : Array(String), io : IO) : Int32
      sub = argv.shift?
      case sub
      when "verify"     then verify(argv, io)
      when "public-key" then print_public_key(argv, io)
      when nil, "--help", "-h"
        io.puts USAGE
        0
      else
        raise UsageError.new("unknown audit subcommand: #{sub}\n#{USAGE}")
      end
    end

    private def verify(argv : Array(String), io : IO) : Int32
      db_flag = nil
      public_key_path = nil
      allow_empty = false
      wanted = Arguments.parse(argv, io, "Usage: cre audit verify [options]") do |parser|
        parser.on("--db=URL", Bootstrap::DB_OPTION_HELP) { |u| db_flag = u }
        parser.on("--public-key=PATH", "Ed25519 public keys (32 bytes hex) that signed the batches, one per line, oldest first") { |p| public_key_path = p }
        parser.on("--allow-empty", "accept a log that has no entries") { allow_empty = true }
      end
      return 0 unless wanted

      hmac_key = Bootstrap.require_hmac_key
      previous_keys = Bootstrap.previous_hmac_keys
      verifiers = Bootstrap.audit_verifiers(public_key_path)

      code, findings = Bootstrap.with_existing_database(db_flag) do |persist|
        text = IO::Memory.new
        {verify_log(persist, hmac_key, previous_keys, verifiers, allow_empty, text), text.to_s}
      end
      io.print findings
      code
    end

    private def verify_log(
      persist : CRE::Persistence::Persistence,
      hmac_key : Bytes,
      previous_keys : Array(Bytes),
      verifiers : Array(CRE::Audit::Signing::Ed25519Verifier),
      allow_empty : Bool,
      io : IO,
    ) : Int32
      entries = persist.audit.count
      if entries == 0 && !allow_empty
        io.puts "audit log is empty, so nothing was verified (pass --allow-empty if that is expected)"
        return 2
      end

      log = CRE::Audit::AuditLog.new(persist, hmac_key)
      results = [
        report(io, "hash chain", log.verify_hash_chain),
        report(io, "HMAC ratchet", log.verify_hmac_ratchet(hmac_key, previous_keys)),
      ]
      if verifiers.empty?
        io.puts "  Merkle batches: not checked (no public key supplied)"
      else
        problem = log.batch_problem(verifiers)
        results << report(io, "Merkle batches", problem.nil?, problem || last_seal(persist))
      end

      if results.all?
        io.puts "audit chain valid: #{entries} entries"
        0
      else
        io.puts "audit chain BROKEN: verification failed"
        2
      end
    end

    private def print_public_key(argv : Array(String), io : IO) : Int32
      return 0 unless Arguments.parse(argv, io, "Usage: cre audit public-key")

      signer = Bootstrap.signer
      raise Bootstrap::ConfigError.new("#{Bootstrap::SIGNING_KEY_VAR} is not set") if signer.nil?
      io.puts signer.public_key.hexstring
      0
    end

    private def last_seal(persist : CRE::Persistence::Persistence) : String?
      persist.audit.last_batch.try { |batch| "sealed up to seq #{batch.end_seq}, root #{batch.merkle_root.hexstring}" }
    end

    private def report(io : IO, label : String, ok : Bool, detail : String? = nil) : Bool
      io.puts "  #{label}: #{ok ? "OK" : "FAILED"}#{" (#{detail})" if detail}"
      ok
    end
  end
end
