# ===================
# ©AngelaMos | 2026
# daemon.cr
#
# Runs the parts of the daemon in a spec, without the command line
#
# run puts an engine, a worker, an evaluator and a scheduler with a tick of 50
# milliseconds on one database, and stops them when its block ends. Telegram,
# the TUI and the batch sealer are not part of it.
#
# Key exports:
#   DaemonSpec.run - gives its block the event bus
#   DaemonSpec.database, credential, policy - what the daemon works on
#   DaemonSpec.wait_until - fails if its block is not true within 5 seconds
#   DaemonSpec::TICK - that interval
#
# Connects to:
#   engine.cr, rotation_worker.cr, evaluator.cr, scheduler.cr - what it runs
#   builder.cr, sqlite_persistence.cr - policies, and a database in memory
# ===================

require "../../src/cre/engine/engine"
require "../../src/cre/engine/rotation_orchestrator"
require "../../src/cre/engine/rotation_worker"
require "../../src/cre/engine/scheduler"
require "../../src/cre/persistence/sqlite/sqlite_persistence"
require "../../src/cre/policy/builder"
require "../../src/cre/policy/evaluator"
require "../../src/cre/rotators/rotator"

module DaemonSpec
  TICK = 50.milliseconds

  def self.policy(name : String = "everything", max_age : Time::Span = 30.days, action : CRE::Policy::Action = :rotate_immediately, &) : CRE::Policy::Policy
    builder = CRE::Policy::Builder.new(name)
    builder.match { |_credential| true }
    builder.max_age(max_age)
    builder.enforce(action)
    yield builder
    builder.build
  end

  def self.policy(name : String = "everything", max_age : Time::Span = 30.days, action : CRE::Policy::Action = :rotate_immediately) : CRE::Policy::Policy
    policy(name, max_age, action) { }
  end

  def self.database(*credentials, & : CRE::Persistence::Sqlite::SqlitePersistence ->) : Nil
    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
    persist.migrate!
    credentials.each { |credential| persist.credentials.insert(credential) }
    yield persist
  ensure
    persist.try(&.close)
  end

  def self.credential(age : Time::Span = 400.days, tags = {} of String => String) : CRE::Domain::Credential
    id = UUID.random
    CRE::Domain::Credential.new(
      id: id, external_id: id.to_s, kind: :env_file, name: "app", tags: tags, created_at: (Time.utc - age).at_beginning_of_second,
    )
  end

  def self.wait_until(limit : Time::Span = 5.seconds, file = __FILE__, line = __LINE__, & : -> Bool) : Nil
    deadline = Time.instant + limit
    until yield
      fail("still not true after #{limit}", file, line) if Time.instant > deadline
      sleep 5.milliseconds
    end
  end

  def self.run(persist : CRE::Persistence::Persistence, policies : Array(CRE::Policy::Policy), rotator : CRE::Rotators::Rotator? = nil, & : CRE::Engine::EventBus ->) : Nil
    engine = CRE::Engine::Engine.new(persist, Bytes.new(32, 1_u8))
    worker = CRE::Engine::RotationWorker.new(engine.bus, CRE::Engine::RotationOrchestrator.new(engine.bus, persist), persist)
    worker.register(rotator.kind, rotator) if rotator
    evaluator = CRE::Policy::Evaluator.new(engine.bus, persist, policies)
    scheduler = CRE::Engine::Scheduler.new(engine.bus, TICK)
    engine.start
    worker.start
    evaluator.start
    scheduler.start
    begin
      yield engine.bus
    ensure
      scheduler.stop
      evaluator.stop
      worker.stop
      engine.stop
    end
  end
end
