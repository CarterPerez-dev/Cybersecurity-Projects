# ===================
# ©AngelaMos | 2026
# cli.cr
#
# Runs cre commands inside the spec process
#
# workspace gives a spec an empty folder and clears the variables that configure
# cre first, so that a developer's own database or keys never reach a spec.
# run_until sends a real signal to this process. It traps the signal before the
# command starts, so a command that does not catch it gives nil instead of
# ending the whole run.
#
# Key exports:
#   CliSpec.workspace, run, run_until - a folder, and commands in it
#   CliSpec.write_audit_log, tamper - seal a log, change it past its triggers
#   CliSpec.with_worker - a worker with the rotators that are configured
#   CliSpec::EVERY_INTEGRATION - the variables that turn every rotator on
#
# Connects to:
#   cli.cr (src) - dispatch runs the command
#   bootstrap.cr - register_rotators fills the worker
# ===================

require "file_utils"
require "../../src/cre/cli/cli"
require "../../src/cre/audit/audit_log"
require "../../src/cre/audit/batch_sealer"
require "../../src/cre/persistence/sqlite/sqlite_persistence"

module CliSpec
  HMAC_KEY_HEX    = "11" * 32
  KEK_HEX         = "22" * 32
  SIGNING_KEY_HEX = "33" * 32

  NEXT_SIGNING_KEY_HEX = "55" * 32

  EVERY_INTEGRATION = {
    "AWS_ACCESS_KEY_ID" => "id", "AWS_SECRET_ACCESS_KEY" => "secret",
    "VAULT_ADDR" => "http://vault.test", "VAULT_TOKEN" => "t",
    "GITHUB_API_BASE" => "http://github.test", "GITHUB_TOKEN" => "t",
  }

  record Result, code : Int32, output : String

  def self.workspace(env = {} of String => String, & : String ->) : Nil
    saved = ENV.to_h
    ENV.keys.each { |name| ENV.delete(name) if name.matches?(/\A(DATABASE_URL|CRE_|AWS_|VAULT_|GITHUB_|TELEGRAM_)/) }
    env.each { |name, value| ENV[name] = value }
    directory = File.tempname("cli_spec_")
    Dir.mkdir(directory)
    begin
      Dir.cd(directory) { yield File.realpath(directory) }
    ensure
      Log.setup_from_env(default_level: :none)
      FileUtils.rm_rf(directory)
      ENV.keys.each { |name| ENV.delete(name) unless saved.has_key?(name) }
      saved.each { |name, value| ENV[name] = value }
    end
  end

  def self.run(*arguments) : Result
    io = IO::Memory.new
    code = CRE::Cli.dispatch(arguments.map(&.to_s).to_a, io)
    Result.new(code, io.to_s)
  end

  def self.run_until(signal : Signal, *arguments, & : ->) : Result?
    signal.trap { }
    finished = Channel(Result).new(1)
    spawn { finished.send(run(*arguments)) }
    begin
      yield
    rescue ex
      end_with(signal, finished)
      raise ex
    end
    end_with(signal, finished)
  ensure
    signal.reset
  end

  private def self.end_with(signal : Signal, finished : Channel(Result)) : Result?
    select
    when result = finished.receive
      return result
    else
      Process.signal(signal, Process.pid)
    end
    select
    when result = finished.receive then result
    when timeout(5.seconds) then nil
    end
  end

  def self.with_database(path : String = "cre.db", & : CRE::Persistence::Sqlite::SqlitePersistence ->) : Nil
    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(path)
    persist.migrate!
    yield persist
  ensure
    persist.try(&.close)
  end

  def self.write_audit_log(path : String = "cre.db", entries : Int32 = 3, signer : CRE::Audit::Signing::Ed25519Signer = self.signer) : Nil
    with_database(path) do |persist|
      log = CRE::Audit::AuditLog.new(persist, HMAC_KEY_HEX.hexbytes)
      entries.times { |i| log.append("rotation.failed", "system", UUID.random, {"rotation_id" => "r-#{i + 1}"}) }
      CRE::Audit::BatchSealer.new(persist, signer).seal_pending
    end
  end

  def self.tamper(sql : String, path : String = "cre.db") : Nil
    with_database(path) do |persist|
      triggers = persist.db.query_all("SELECT name FROM sqlite_master WHERE type = 'trigger'", as: String)
      triggers.each { |name| persist.db.exec("DROP TRIGGER #{name}") }
      persist.db.exec(sql)
    end
  end

  def self.signer : CRE::Audit::Signing::Ed25519Signer
    CRE::Audit::Signing::Ed25519Signer.new(SIGNING_KEY_HEX.hexbytes)
  end

  def self.next_signer : CRE::Audit::Signing::Ed25519Signer
    CRE::Audit::Signing::Ed25519Signer.new(NEXT_SIGNING_KEY_HEX.hexbytes)
  end

  def self.publish_keys(path : String, *signers) : Nil
    File.write(path, signers.map(&.public_key.hexstring).join('\n') + "\n")
  end

  def self.registered_kinds(io : IO = IO::Memory.new) : Array(Symbol)
    with_worker(io, &.kinds)
  end

  def self.with_worker(io : IO = IO::Memory.new, & : CRE::Engine::RotationWorker -> T) : T forall T
    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
    bus = CRE::Engine::EventBus.new
    worker = CRE::Engine::RotationWorker.new(bus, CRE::Engine::RotationOrchestrator.new(bus, persist), persist)
    CRE::Cli::Bootstrap.register_rotators(worker, io)
    yield worker
  ensure
    persist.try(&.close)
  end
end
