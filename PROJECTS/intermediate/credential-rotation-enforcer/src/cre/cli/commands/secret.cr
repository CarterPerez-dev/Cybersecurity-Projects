# ===================
# ©AngelaMos | 2026
# secret.cr
#
# 'cre secret show', which prints a stored secret
#
# Without --version it is the current one. The audit log gets an entry before
# anything is printed, and if that entry cannot be written, nothing is. So
# nobody reads a secret without a trace, and the command needs the HMAC key as
# well as the KEK. Log lines go to stderr, because stdout carries the secret.
#
# Connects to:
#   secret_store.cr - opens the stored version
#   audit_log.cr - takes the secret.read entry
#   bootstrap.cr - has the keys, the database and the name of the account
#   cli.cr - runs it
# ===================

require "../bootstrap"
require "../../audit/audit_log"
require "../../engine/secret_store"

module CRE::Cli::Commands
  class Secret
    USAGE = "Usage: cre secret show <credential-id> [--version=ID] [--db=URL]"

    def execute(argv : Array(String), io : IO) : Int32
      sub = argv.shift?
      case sub
      when "show" then show(argv, io)
      when nil, "--help", "-h"
        io.puts USAGE
        0
      else
        io.puts "unknown secret subcommand: #{sub}"
        64
      end
    end

    private def show(argv : Array(String), io : IO) : Int32
      _help_requested = false
      db_flag = nil
      version_flag = nil
      cred_id_str = nil

      OptionParser.parse(argv) do |parser|
        parser.banner = USAGE
        parser.on("--version=ID", "a stored version other than the current one") { |v| version_flag = v }
        parser.on("--db=URL", Bootstrap::DB_OPTION_HELP) { |u| db_flag = u }
        parser.on("-h", "--help", "show this help") { _help_requested = true; io.puts parser }
        parser.unknown_args { |args| cred_id_str = args.first? }
      end
      return 0 if _help_requested

      if cred_id_str.nil?
        io.puts USAGE
        return 64
      end

      cred_id = UUID.new(cred_id_str.not_nil!) rescue nil
      if cred_id.nil?
        io.puts "invalid credential id"
        return 64
      end

      envelope = Bootstrap.require_envelope
      hmac_key = Bootstrap.require_hmac_key
      Bootstrap.log_to_stderr
      Bootstrap.with_existing_database(db_flag) do |persist|
        credential = persist.credentials.find(cred_id)
        if credential.nil?
          io.puts "credential not found: #{cred_id}"
          return 1
        end
        version = find_version(persist, credential, version_flag)
        if version.nil?
          io.puts "credential #{cred_id} has no #{version_flag ? "version #{version_flag}" : "stored secret"}"
          return 1
        end

        secret = CRE::Engine::SecretStore.new(persist, envelope).open(credential, version)
        CRE::Audit::AuditLog.new(persist, hmac_key).append("secret.read", Bootstrap.cli_actor, cred_id, {"version_id" => version.id.to_s})
        io.write(secret)
        io.puts
        0
      end
    end

    private def find_version(persist : CRE::Persistence::Persistence, credential : CRE::Domain::Credential, version_flag : String?) : CRE::Domain::CredentialVersion?
      id = version_flag ? (UUID.new(version_flag) rescue nil) : credential.current_version_id
      version = id && persist.versions.find(id)
      version if version && version.credential_id == credential.id
    end
  end
end
