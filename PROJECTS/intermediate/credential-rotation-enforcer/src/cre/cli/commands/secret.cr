# ===================
# ©AngelaMos | 2026
# secret.cr
#
# 'cre secret show', which prints a stored secret
#
# Without --version it is the current one. If a rotation has stored another one
# and has not completed, nobody can tell from here which of them is in use, so a
# warning names both. The audit log gets an entry before anything is printed,
# and if that entry cannot be written, nothing is. So nobody reads a secret
# without a trace, and the command needs the HMAC key as well as the KEK. Log
# lines and the warning go to stderr, because stdout carries the secret.
#
# Connects to:
#   secret_store.cr - opens the stored version
#   audit_log.cr - takes the secret.read entry
#   bootstrap.cr - has the keys, the database and the name of the account
#   cli.cr - runs it
# ===================

require "../arguments"
require "../bootstrap"
require "../../audit/audit_log"
require "../../engine/secret_store"

module CRE::Cli::Commands
  class Secret
    USAGE = "Usage: cre secret show <credential-id> [--version=ID] [--db=URL]"

    def initialize(@errors : IO)
    end

    def execute(argv : Array(String), io : IO) : Int32
      sub = argv.shift?
      case sub
      when "show" then show(argv, io)
      when nil, "--help", "-h"
        io.puts USAGE
        0
      else
        raise UsageError.new("unknown secret subcommand: #{sub}\n#{USAGE}")
      end
    end

    private def show(argv : Array(String), io : IO) : Int32
      db_flag = nil
      version_flag = nil
      wanted = Arguments.parse(argv, io, USAGE, "<credential-id>") do |parser|
        parser.on("--version=ID", "a stored version other than the current one") { |v| version_flag = v }
        parser.on("--db=URL", Bootstrap::DB_OPTION_HELP) { |u| db_flag = u }
      end
      return 0 unless wanted

      cred_id = Arguments.credential_id(argv.first)
      envelope = Bootstrap.require_envelope
      hmac_key = Bootstrap.require_hmac_key
      Bootstrap.log_to_stderr
      Bootstrap.with_existing_database(db_flag, upgrade: true) do |persist|
        credential = persist.credentials.find(cred_id)
        raise "credential not found: #{cred_id}" if credential.nil?
        version = find_version(persist, credential, version_flag)
        raise not_found(credential, version_flag) if version.nil?

        secret = CRE::Engine::SecretStore.new(persist.versions, envelope).open(credential, version)
        CRE::Audit::AuditLog.new(persist, hmac_key).append("secret.read", Bootstrap.cli_actor, cred_id, {"version_id" => version.id.to_s})
        warn_of_pending_secret(credential) if version_flag.nil?
        io.write(secret)
        io.puts
        0
      end
    end

    private def not_found(credential : CRE::Domain::Credential, version_flag : String?) : String
      return "credential #{credential.id} has no version #{version_flag}" if version_flag
      pending = credential.pending_version_id
      return "credential #{credential.id} has no stored secret" if pending.nil?
      "credential #{credential.id} has no current secret, but a rotation has stored version #{pending} and has not completed; --version=#{pending} prints that one"
    end

    private def warn_of_pending_secret(credential : CRE::Domain::Credential) : Nil
      pending = credential.pending_version_id
      return if pending.nil?
      @errors.puts "warning: a rotation has stored version #{pending} and has not completed; that one may be in use instead of the current version #{credential.current_version_id}"
    end

    private def find_version(persist : CRE::Persistence::Persistence, credential : CRE::Domain::Credential, version_flag : String?) : CRE::Domain::CredentialVersion?
      id = version_flag ? UUID.parse?(version_flag) : credential.current_version_id
      version = id && persist.versions.find(id)
      version if version && version.credential_id == credential.id
    end
  end
end
