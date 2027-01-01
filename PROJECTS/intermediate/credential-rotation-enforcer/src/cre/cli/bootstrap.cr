# ===================
# ©AngelaMos | 2026
# bootstrap.cr
#
# Turns options and environment variables into what the commands work with
#
# A variable that is set but empty counts as not set, and one that is malformed
# raises ConfigError with its name, so that no typo passes for a default.
# with_existing_database refuses a name that leads to no cre database: SQLite
# would create the file, and a typo would look like an empty database. It
# changes nothing either, unless the command writes anyway and asks for the
# current schema. For a command that only reads, its block runs again if
# somebody has changed the file meanwhile, so nothing may be printed in it. No
# message may show a database password. redact_db_url takes it out of a URL, and
# redact_typed out of each argument and variable that a message quotes. Only as
# a whole can those be found safely, because a password may have blanks in it.
# POSTGRES_URL refuses a URL in which an @, a / or a : is not encoded: the
# driver would take a part of it for the host or the user, and say so. cli_actor
# takes the account from getuid, because whoever runs cre can set USER and
# SUDO_USER. SUDO_USER is only added behind it.
#
# Key exports:
#   require_hmac_key, require_envelope, signer - the three keys of cre
#   tick_interval, seal_interval, audit_failure_mode - settings of the daemon
#   build_persistence, with_existing_database - open SQLite or Postgres
#   redact_db_url, redact_typed - take the password out of what is printed
#   register_rotators, wire_telegram - the integrations that are configured
#   LogBackend - drops a log line that it cannot write instead of raising
#
# Connects to:
#   daemon.cr and most of commands/ - take keys, database and log from here
#   cli.cr - turns ConfigError into exit code 78
#   sqlite_persistence.cr, postgres_persistence.cr - the two databases
#   retry.cr - gets the timeouts of its requests from apply_http_timeouts
# ===================

require "log"
require "system/user"
require "../crypto/kek"
require "../crypto/envelope"
require "../audit/signing"
require "../persistence/persistence"
require "../persistence/sqlite/sqlite_persistence"
require "../persistence/postgres/postgres_persistence"
require "../policy/policy"
require "../engine/rotation_worker"
require "../engine/subscribers/audit_subscriber"
require "../http/retry"
require "../notifiers/telegram"
require "../notifiers/telegram_bot"
require "../notifiers/telegram_subscriber"
require "../rotators/env_file"
require "../rotators/aws_secrets"
require "../rotators/vault_dynamic"
require "../rotators/github_pat"
require "../aws/secrets_client"
require "../vault/client"
require "../github/client"

module CRE::Cli::Bootstrap
  alias AuditFailureMode = Engine::Subscribers::AuditSubscriber::FailureMode

  DATABASE_URL_VAR    = "DATABASE_URL"
  DB_PATH_VAR         = "CRE_DB_PATH"
  HMAC_KEY_VAR        = "CRE_HMAC_KEY_HEX"
  OLD_HMAC_KEYS_VAR   = "CRE_HMAC_KEY_HEX_PREVIOUS"
  KEK_HEX_VAR         = "CRE_KEK_HEX"
  KEK_VERSION_VAR     = "CRE_KEK_VERSION"
  SIGNING_KEY_VAR     = "CRE_SIGNING_KEY_HEX"
  PUBLIC_KEY_VAR      = "CRE_AUDIT_PUBLIC_KEY_HEX"
  SEAL_INTERVAL_VAR   = "CRE_SEAL_INTERVAL_SECONDS"
  TICK_VAR            = "CRE_TICK_SECONDS"
  AUDIT_FAILURE_VAR   = "CRE_AUDIT_FAILURE_MODE"
  CONNECT_TIMEOUT_VAR = "CRE_HTTP_CONNECT_TIMEOUT_S"
  READ_TIMEOUT_VAR    = "CRE_HTTP_READ_TIMEOUT_S"
  GITHUB_API_VAR      = "GITHUB_API_BASE"
  VIEWER_CHATS_VAR    = "TELEGRAM_VIEWER_CHATS"
  OPERATOR_CHATS_VAR  = "TELEGRAM_OPERATOR_CHATS"

  DEFAULT_DB_PATH      = "cre.db"
  DEFAULT_AWS_REGION   = "us-east-1"
  DEFAULT_KEK_VERSION  =   1
  DEFAULT_TICK_SECONDS =  60
  DEFAULT_SEAL_SECONDS = 300

  MEMORY_DB            = ":memory:"
  READ_ATTEMPTS        =  5
  KEY_SIZE             = 32
  DB_OPTION_HELP       = "sqlite:PATH, PATH or postgres://... (default: $#{DATABASE_URL_VAR}, $#{DB_PATH_VAR}, ./#{DEFAULT_DB_PATH})"
  INTERVAL_OPTION_HELP = "scheduler tick interval (default: $#{TICK_VAR}, #{DEFAULT_TICK_SECONDS})"

  POSTGRES_URL      = /\Apostgres(?:ql)?:\/\/(?:[^@\/?#:+]*(?::[^@\/?#:+]*)?@)?(?:\[[^@\/?#\]]*\]|[^@\/?#:]*)(?::\d*)?(?:\/[^@?#]*)?(?:\?(?:[^=&#@]+=[^&#]*(?:&|\z))*)?\z/
  ENCODING_HINT     = "an @, /, ?, #, : or + in the user name or the password has to be written as %40, %2F, %3F, %23, %3A or %2B"
  PASSWORD_IN_QUERY = /(?<=password=).+?(?=[&;][^&;=]+=|\z)/im
  PASSWORD_AS_PORT  = /\A((?:postgres(?:ql)?:\/)?[^:@\/?#\[]*:)(?!\d*(?:[\/?#;]|\z)).*/im
  BEFORE_A_DB_URL   = /\A(?:[^:]*?(?=postgres(?:ql)?:|[a-z][a-z0-9+.\-]*:\/\/)|--[a-z-]+=)/i

  class ConfigError < Exception; end

  def self.require_hmac_key : Bytes
    hex = ENV[HMAC_KEY_VAR]?.presence
    if hex.nil?
      raise ConfigError.new(
        "#{HMAC_KEY_VAR} is required for cre to start. Generate one with:\n  openssl rand -hex 32\nThen export it before invoking cre.",
      )
    end
    decode_key(hex, HMAC_KEY_VAR)
  end

  def self.previous_hmac_keys : Array(Bytes)
    decode_keys(ENV[OLD_HMAC_KEYS_VAR]? || "", OLD_HMAC_KEYS_VAR)
  end

  def self.require_envelope : Crypto::Envelope
    if ENV[KEK_HEX_VAR]?.presence.nil?
      raise ConfigError.new(
        "#{KEK_HEX_VAR} is required to store and read rotated secrets. Generate with:\n  openssl rand -hex 32\nKEK rotation: bump #{KEK_VERSION_VAR}.",
      )
    end
    Crypto::Envelope.new(Crypto::Kek::EnvKek.new(KEK_HEX_VAR, kek_version))
  rescue ex : Crypto::Kek::InvalidKekError
    raise ConfigError.new(ex.message, cause: ex)
  end

  def self.kek_version : Int32
    whole_number(KEK_VERSION_VAR, DEFAULT_KEK_VERSION)
  end

  def self.signer : Audit::Signing::Ed25519Signer?
    hex = ENV[SIGNING_KEY_VAR]?.presence
    return if hex.nil?
    Audit::Signing::Ed25519Signer.new(decode_key(hex, SIGNING_KEY_VAR))
  end

  def self.audit_verifiers(path : String?) : Array(Audit::Signing::Ed25519Verifier)
    if path
      raise ConfigError.new("public key file not found: #{path}") unless File.exists?(path)
      keys = decode_keys(File.read(path), path)
      raise ConfigError.new("there is no public key in #{path}") if keys.empty?
    else
      keys = decode_keys(ENV[PUBLIC_KEY_VAR]? || "", PUBLIC_KEY_VAR)
    end
    keys.map { |key| Audit::Signing::Ed25519Verifier.new(key) }
  end

  def self.seal_interval : Time::Span
    whole_number(SEAL_INTERVAL_VAR, DEFAULT_SEAL_SECONDS).seconds
  end

  def self.tick_interval(flag : Int32?) : Time::Span
    (flag || whole_number(TICK_VAR, DEFAULT_TICK_SECONDS)).seconds
  end

  def self.audit_failure_mode : AuditFailureMode
    text = ENV[AUDIT_FAILURE_VAR]?.presence
    return AuditFailureMode::Panic if text.nil?
    AuditFailureMode.parse?(text) || raise ConfigError.new("#{AUDIT_FAILURE_VAR} must be panic or warn, not '#{text}'")
  end

  def self.apply_http_timeouts : Nil
    CRE::Http.connect_timeout = seconds(CONNECT_TIMEOUT_VAR, CRE::Http::CONNECT_TIMEOUT)
    CRE::Http.read_timeout = seconds(READ_TIMEOUT_VAR, CRE::Http::READ_TIMEOUT)
  end

  class LogBackend < ::Log::IOBackend
    def write(entry : ::Log::Entry) : Nil
      super
    rescue IO::Error
    end
  end

  def self.log_to(io : IO, mode : ::Log::DispatchMode = :async) : Nil
    ::Log.setup(:info, LogBackend.new(io, dispatcher: mode))
  end

  def self.log_to_stderr : Nil
    log_to(STDERR)
  end

  def self.database_url(flag : String?) : String
    target = flag || ENV[DATABASE_URL_VAR]?.presence || ENV[DB_PATH_VAR]?.presence || DEFAULT_DB_PATH
    target.matches?(/\A[a-z][a-z0-9+.\-]*:/i) ? target : "sqlite:#{target}"
  end

  def self.with_existing_database(flag : String?, upgrade : Bool = false, & : Persistence::Persistence -> T) : T forall T
    url = database_url(flag)
    path = url.lchop?("sqlite:")
    in_memory = path == MEMORY_DB
    not_found = ConfigError.new("no cre database at #{redact_db_url(url)}; name another with --db or #{DATABASE_URL_VAR}, or create it with 'cre migrate'")
    raise not_found if path && !in_memory && !File.exists?(path)

    write = upgrade || in_memory
    READ_ATTEMPTS.times do
      persist = build_persistence(url, read_only: !write)
      begin
        raise not_found unless in_memory || persist.migrated?
        if write
          persist.migrate!
        elsif !persist.readable?
          raise outdated(url)
        end
        result = yield persist
        return result unless persist.changed_while_reading?
      rescue ex
        raise ex unless persist.changed_while_reading?
      ensure
        persist.close
      end
    end
    raise "the database #{redact_db_url(url)} keeps changing while cre reads it, so nothing that it found would be certain; try again later"
  end

  def self.build_persistence(url : String, read_only : Bool = false) : Persistence::Persistence
    if path = url.lchop?("sqlite:")
      raise ConfigError.new("the database URL '#{url}' names no file") if path.empty?
      Persistence::Sqlite::SqlitePersistence.new(path, read_only)
    elsif url.starts_with?("postgres://") || url.starts_with?("postgresql://")
      raise ConfigError.new("malformed database URL: #{redact_db_url(url)} (#{ENCODING_HINT})") unless url.matches?(POSTGRES_URL)
      Persistence::Postgres::PostgresPersistence.new(url)
    else
      raise ConfigError.new("unknown database URL: #{redact_db_url(url)} (expected sqlite:PATH or postgres://...)")
    end
  rescue ex : DB::ConnectionRefused | File::Error
    raise DB::ConnectionRefused.new("cannot open the database #{redact_db_url(url)}", cause: ex)
  rescue ex : URI::Error
    raise ConfigError.new("malformed database URL: #{redact_db_url(url)} (#{ex.message})", cause: ex)
  end

  def self.register_rotators(worker : Engine::RotationWorker, io : IO) : Nil
    worker.register(:env_file, Rotators::EnvFileRotator.new)

    if (aws_id = ENV["AWS_ACCESS_KEY_ID"]?.presence) && (aws_secret = ENV["AWS_SECRET_ACCESS_KEY"]?.presence)
      client = Aws::SecretsManagerClient.new(
        access_key_id: aws_id,
        secret_access_key: aws_secret,
        region: ENV["AWS_REGION"]?.presence || DEFAULT_AWS_REGION,
        endpoint: ENV["AWS_ENDPOINT"]?.presence,
        session_token: ENV["AWS_SESSION_TOKEN"]?.presence,
      )
      worker.register(:aws_secretsmgr, Rotators::AwsSecretsRotator.new(client))
    end

    if (vault_addr = ENV["VAULT_ADDR"]?.presence) && (vault_token = ENV["VAULT_TOKEN"]?.presence)
      client = Vault::Client.new(addr: vault_addr, token: vault_token)
      worker.register(:vault_dynamic, Rotators::VaultDynamicRotator.new(client))
    end

    if gh_token = ENV["GITHUB_TOKEN"]?.presence
      if api = ENV[GITHUB_API_VAR]?.presence
        client = Github::Client.new(token: gh_token, api_base: api)
        worker.register(:github_pat, Rotators::GithubPatRotator.new(client))
      else
        io.puts "note: github_pat is off. GitHub has no API that creates personal access tokens, so it only runs against an emulator named in #{GITHUB_API_VAR}"
      end
    end
  end

  def self.wire_telegram(bus : Engine::EventBus, persist : Persistence::Persistence, worker : Engine::RotationWorker, io : IO) : {Notifiers::TelegramSubscriber?, Notifiers::TelegramBot?}
    token = ENV["TELEGRAM_TOKEN"]?.presence
    return {nil, nil} if token.nil?

    viewer_chats = chat_ids(VIEWER_CHATS_VAR)
    operator_chats = chat_ids(OPERATOR_CHATS_VAR)
    all_chats = (viewer_chats + operator_chats).uniq

    if all_chats.empty?
      io.puts "warning: TELEGRAM_TOKEN set but no #{VIEWER_CHATS_VAR} / #{OPERATOR_CHATS_VAR}; skipping bot"
      return {nil, nil}
    end

    telegram = Notifiers::Telegram.new(token)
    subscriber = Notifiers::TelegramSubscriber.new(bus, telegram, all_chats)
    bot = Notifiers::TelegramBot.new(
      bus: bus, telegram: telegram, persistence: persist, worker: worker,
      viewer_chats: viewer_chats, operator_chats: operator_chats,
    )
    {subscriber, bot}
  end

  def self.policy_summary : String
    names = CRE::Policy.registry.map(&.name)
    names.empty? ? "none compiled in, so nothing will be enforced (see policies/)" : names.join(", ")
  end

  def self.cli_actor : String
    uid = LibC.getuid.to_s
    account = System::User.find_by?(id: uid).try(&.username) || uid
    person = ENV["SUDO_USER"]?.presence
    person ? "cli:#{account} (sudo: #{person})" : "cli:#{account}"
  end

  def self.redact_db_url(url : String) : String
    scheme = url[/\A(?:sqlite:|[a-z][a-z0-9+.\-]*:\/\/)/i]? || ""
    address = url.lchop(scheme).gsub(PASSWORD_IN_QUERY, "****").sub(/.*:.*@/m, "****:****@")
    for_a_server = scheme.ends_with?("://") || address.matches?(/\Apostgres(?:ql)?:/i)
    address = address.sub(PASSWORD_AS_PORT, "\\1****") if for_a_server && !address.includes?('@')
    "#{scheme}#{address}"
  end

  def self.redact_typed(message : String, arguments : Array(String)) : String
    typed = (arguments + arguments.map(&.partition('=').last) + ENV.values).map(&.scrub).uniq!
    typed.sort_by!(&.size).reverse!.reduce(message.scrub) do |text, part|
      before = part[BEFORE_A_DB_URL]? || ""
      shown = before + redact_db_url(part.lchop(before))
      next text if shown == part
      {part, CRE.one_line(part), part.inspect_unquoted}.reduce(text) { |rest, form| rest.gsub(form, CRE.one_line(shown)) }
    end
  end

  private def self.outdated(url : String) : ConfigError
    ConfigError.new("the schema of #{redact_db_url(url)} is too old for this version of cre, and a command that only reads does not change it; run 'cre migrate' first, and for a backup run it on a copy")
  end

  private def self.whole_number(variable : String, default : Int32) : Int32
    text = ENV[variable]?.presence
    return default if text.nil?
    number = text.to_i?
    raise ConfigError.new("#{variable} must be a whole number from 1 on, not '#{text}'") unless number && number >= 1
    number
  end

  private def self.seconds(variable : String, default : Time::Span) : Time::Span
    text = ENV[variable]?.presence
    return default if text.nil?
    number = text.to_f?
    raise ConfigError.new("#{variable} must be a number of seconds above 0, not '#{text}'") unless number && 0 < number <= Int32::MAX
    number.seconds
  end

  private def self.chat_ids(variable : String) : Array(Int64)
    list = ENV[variable]? || ""
    list.split(/[\s,]+/, remove_empty: true).map do |text|
      text.to_i64? || raise ConfigError.new("#{variable} must be a list of chat ids, which are whole numbers, not '#{list}'")
    end
  end

  private def self.decode_keys(list : String, source : String) : Array(Bytes)
    list.split(/[\s,]+/, remove_empty: true).map { |hex| decode_key(hex, source) }
  end

  private def self.decode_key(hex : String, source : String) : Bytes
    key = hex.hexbytes?
    raise ConfigError.new("#{source} must be #{KEY_SIZE * 2} hex characters (#{KEY_SIZE} bytes)") unless key && key.size == KEY_SIZE
    key
  end
end
