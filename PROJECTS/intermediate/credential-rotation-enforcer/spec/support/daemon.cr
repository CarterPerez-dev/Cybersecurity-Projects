# ===================
# ©AngelaMos | 2026
# daemon.cr
#
# Runs the parts of the daemon in a spec, without the command line
#
# run puts an engine, a worker, an evaluator and a scheduler with a tick of 50
# milliseconds on one database, and stops them when its block ends. Telegram,
# the TUI and the batch sealer are not part of it. The bus keeps the order of
# the events, so when a Marker comes out of it, every event from before has been
# handed over. Nobody has to guess how long that takes.
#
# Key exports:
#   DaemonSpec.run - gives its block the event bus
#   DaemonSpec.database, credential, policy - what the daemon works on
#   DaemonSpec.wait_until - fails if its block is not true after PATIENCE
#   DaemonSpec.wait_for - the next event of a class, with the same limit
#   DaemonSpec.settle - waits until every subscriber has its events
#   DaemonSpec.published - all events that one subscriber got until now
#   DaemonSpec.pass_ticks - waits for some more ticks of the scheduler
#   DaemonSpec.stop - stops a worker, and fails if that takes too long
#   EventBus#full? - whether the next publish would have to wait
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

class CRE::Engine::EventBus
  def full? : Bool
    @inbox.@queue.try(&.size) == @inbox.@capacity
  end
end

module DaemonSpec
  TICK     = 50.milliseconds
  PATIENCE = 30.seconds

  class Marker < CRE::Events::Event
  end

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

  def self.wait_until(file = __FILE__, line = __LINE__, & : -> Bool) : Nil
    deadline = Time.instant + PATIENCE
    until yield
      fail("still not true after #{PATIENCE}", file, line) if Time.instant > deadline
      sleep 5.milliseconds
    end
  end

  def self.settle(bus : CRE::Engine::EventBus) : Nil
    behind = bus.subscribe(&.is_a?(Marker))
    published(bus, behind)
    behind.close
  end

  def self.published(bus : CRE::Engine::EventBus, events : ::Channel(CRE::Events::Event)) : Array(CRE::Events::Event)
    bus.publish(Marker.new)
    received = [] of CRE::Events::Event
    wait_for(Marker, events) { |event| received << event }
    received
  end

  def self.wait_for(type : T.class, events : ::Channel(CRE::Events::Event), file = __FILE__, line = __LINE__, & : CRE::Events::Event ->) : T forall T
    loop do
      select
      when event = events.receive
        return event if event.is_a?(T)
        yield event
      when timeout(PATIENCE)
        fail("no #{type} within #{PATIENCE}", file, line)
      end
    end
  end

  def self.wait_for(type : T.class, events : ::Channel(CRE::Events::Event), file = __FILE__, line = __LINE__) : T forall T
    wait_for(type, events, file, line) { }
  end

  def self.pass_ticks(bus : CRE::Engine::EventBus, count : Int32) : Nil
    ticks = bus.subscribe(&.is_a?(CRE::Events::SchedulerTick))
    count.times { wait_for(CRE::Events::SchedulerTick, ticks) }
    ticks.close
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
      stop(worker)
      engine.stop
    end
  end

  def self.stop(worker : CRE::Engine::RotationWorker, file = __FILE__, line = __LINE__) : Nil
    stopped = ::Channel(Nil).new
    spawn do
      worker.stop
      stopped.close
    end
    select
    when stopped.receive?
    when timeout(PATIENCE)
      fail("the worker has not stopped within #{PATIENCE}", file, line)
    end
  end
end
