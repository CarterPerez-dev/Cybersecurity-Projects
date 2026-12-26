# ===================
# ©AngelaMos | 2026
# bootstrap.cr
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
  DATABASE_URL_VAR  = "DATABASE_URL"
  DB_PATH_VAR       = "CRE_DB_PATH"
  HMAC_KEY_VAR      = "CRE_HMAC_KEY_HEX"
  OLD_HMAC_KEYS_VAR = "CRE_HMAC_KEY_HEX_PREVIOUS"
  KEK_HEX_VAR       = "CRE_KEK_HEX"
  KEK_VERSION_VAR   = "CRE_KEK_VERSION"
  SIGNING_KEY_VAR   = "CRE_SIGNING_KEY_HEX"
  PUBLIC_KEY_VAR    = "CRE_AUDIT_PUBLIC_KEY_HEX"
  SEAL_INTERVAL_VAR = "CRE_SEAL_INTERVAL_SECONDS"
  TICK_VAR          = "CRE_TICK_SECONDS"
  GITHUB_API_VAR    = "GITHUB_API_BASE"

  DEFAULT_DB_PATH = "cre.db"
  MEMORY_DB       = ":memory:"
  DB_OPTION_HELP  = "sqlite:PATH, PATH or postgres://... (default: $#{DATABASE_URL_VAR}, $#{DB_PATH_VAR}, ./#{DEFAULT_DB_PATH})"
  KEY_SIZE        = 32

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

  # The order matters to AuditLog#verify_hmac_ratchet: oldest first.
  def self.previous_hmac_keys : Array(Bytes)
    decode_keys(ENV[OLD_HMAC_KEYS_VAR]? || "", OLD_HMAC_KEYS_VAR)
  end

  def self.require_envelope : Crypto::Envelope
    hex = ENV[KEK_HEX_VAR]?.presence
    if hex.nil?
      raise ConfigError.new(
        "#{KEK_HEX_VAR} is required to store and read rotated secrets. Generate with:\n  openssl rand -hex 32\nKEK rotation: bump #{KEK_VERSION_VAR}.",
      )
    end
    decode_key(hex, KEK_HEX_VAR)
    Crypto::Envelope.new(Crypto::Kek::EnvKek.new(KEK_HEX_VAR, kek_version))
  end

  def self.kek_version : Int32
    (ENV[KEK_VERSION_VAR]? || "1").to_i
  end

  # Returns an Ed25519 signer when CRE_SIGNING_KEY_HEX is set, nil otherwise.
  # When nil, batch sealing is disabled and 'cre audit verify' will skip the
  # Merkle layer.
  def self.signer : Audit::Signing::Ed25519Signer?
    hex = ENV[SIGNING_KEY_VAR]?.presence
    return if hex.nil?
    Audit::Signing::Ed25519Signer.new(decode_key(hex, SIGNING_KEY_VAR))
  end

  # The order matters to Audit::BatchChain: oldest first.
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
    seconds = (ENV[SEAL_INTERVAL_VAR]? || "300").to_i
    seconds.seconds
  end

  def self.tick_seconds : Int32
    (ENV[TICK_VAR]? || "60").to_i
  end

  # Drops a line that it cannot write. A full disk, or a reader that is gone, must not end the fiber
  # that logs: that may be the one that rotates.
  class LogBackend < ::Log::IOBackend
    def write(entry : ::Log::Entry) : Nil
      super
    rescue IO::Error
    end
  end

  def self.log_to(io : IO, mode : ::Log::DispatchMode = :async) : Nil
    ::Log.setup(:info, LogBackend.new(io, dispatcher: mode))
  end

  # For commands whose stdout another program reads, because Log writes there by default.
  def self.log_to_stderr : Nil
    log_to(STDERR)
  end

  def self.database_url(flag : String?) : String
    target = flag || ENV[DATABASE_URL_VAR]?.presence || ENV[DB_PATH_VAR]?.presence || DEFAULT_DB_PATH
    target.matches?(/\A[a-z][a-z0-9+.\-]*:/i) ? target : "sqlite:#{target}"
  end

  # For every command that works on what a daemon has already written. SQLite creates a missing file
  # and migrate! missing tables, so without these checks a wrong name looks like an empty database.
  def self.with_existing_database(flag : String?, & : Persistence::Persistence -> T) : T forall T
    url = database_url(flag)
    path = url.lchop?("sqlite:")
    in_memory = path == MEMORY_DB
    not_found = ConfigError.new("no cre database at #{redact_db_url(url)}; name another with --db or #{DATABASE_URL_VAR}, or create it with 'cre migrate'")
    raise not_found if path && !in_memory && !File.exists?(path)

    persist = build_persistence(url)
    begin
      raise not_found unless in_memory || persist.migrated?
      persist.migrate!
      yield persist
    ensure
      persist.close
    end
  end

  def self.build_persistence(url : String) : Persistence::Persistence
    if url.starts_with?("sqlite:")
      Persistence::Sqlite::SqlitePersistence.new(url.lchop("sqlite:"))
    elsif url.starts_with?("postgres://") || url.starts_with?("postgresql://")
      Persistence::Postgres::PostgresPersistence.new(url)
    else
      raise ConfigError.new("unknown database URL: #{redact_db_url(url)} (expected sqlite:PATH or postgres://...)")
    end
  rescue ex : DB::ConnectionRefused
    raise DB::ConnectionRefused.new("cannot open the database #{redact_db_url(url)}", cause: ex)
  end

  def self.register_rotators(worker : Engine::RotationWorker, io : IO) : Nil
    worker.register(:env_file, Rotators::EnvFileRotator.new)

    if (aws_id = ENV["AWS_ACCESS_KEY_ID"]?) && (aws_secret = ENV["AWS_SECRET_ACCESS_KEY"]?)
      client = Aws::SecretsManagerClient.new(
        access_key_id: aws_id,
        secret_access_key: aws_secret,
        region: ENV["AWS_REGION"]? || "us-east-1",
        endpoint: ENV["AWS_ENDPOINT"]?,
        session_token: ENV["AWS_SESSION_TOKEN"]?,
      )
      worker.register(:aws_secretsmgr, Rotators::AwsSecretsRotator.new(client))
    end

    if (vault_addr = ENV["VAULT_ADDR"]?) && (vault_token = ENV["VAULT_TOKEN"]?)
      client = Vault::Client.new(addr: vault_addr, token: vault_token)
      worker.register(:vault_dynamic, Rotators::VaultDynamicRotator.new(client))
    end

    if gh_token = ENV["GITHUB_TOKEN"]?
      if api = ENV[GITHUB_API_VAR]?.presence
        client = Github::Client.new(token: gh_token, api_base: api)
        worker.register(:github_pat, Rotators::GithubPatRotator.new(client))
      else
        io.puts "note: github_pat is off. GitHub has no API that creates personal access tokens, so it only runs against an emulator named in #{GITHUB_API_VAR}"
      end
    end
  rescue ex
    io.puts "warning: rotator wiring failed: #{ex.message}"
  end

  def self.wire_telegram(bus : Engine::EventBus, persist : Persistence::Persistence, worker : Engine::RotationWorker, io : IO) : {Notifiers::TelegramSubscriber?, Notifiers::TelegramBot?}
    token = ENV["TELEGRAM_TOKEN"]?.presence
    return {nil, nil} if token.nil?

    viewer_chats = parse_chat_ids(ENV["TELEGRAM_VIEWER_CHATS"]?)
    operator_chats = parse_chat_ids(ENV["TELEGRAM_OPERATOR_CHATS"]?)
    all_chats = (viewer_chats + operator_chats).uniq

    if all_chats.empty?
      io.puts "warning: TELEGRAM_TOKEN set but no TELEGRAM_VIEWER_CHATS / TELEGRAM_OPERATOR_CHATS; skipping bot"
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

  # Only the account of the process can be relied on, because whoever runs cre can set USER and
  # SUDO_USER. The latter is added, because it tells who is behind a shared account, but it must never
  # take the place of the account.
  def self.cli_actor : String
    uid = LibC.getuid.to_s
    account = System::User.find_by?(id: uid).try(&.username) || uid
    person = ENV["SUDO_USER"]?.presence
    person ? "cli:#{account} (sudo: #{person})" : "cli:#{account}"
  end

  def self.redact_db_url(url : String) : String
    url.gsub(/:\/\/[^:]+:[^@]+@/) { |_| "://****:****@" }
  end

  private def self.parse_chat_ids(raw : String?) : Array(Int64)
    (raw || "").split(/[\s,]+/, remove_empty: true).map(&.to_i64)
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
