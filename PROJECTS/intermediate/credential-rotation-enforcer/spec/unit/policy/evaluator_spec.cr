# ===================
# ©AngelaMos | 2026
# evaluator_spec.cr
#
# Tests for the policy evaluator, called directly and run by ticks
#
# Tests:
#   An overdue credential is a violation, with a rotation or with an alert
#   Reports come once a day, requests for a rotation on every tick
#   Two policies for one credential give an alert and no rotation
#   Rows that cannot be read and database errors do not stop the evaluation
#   It does not hold up the bus, and it publishes nothing more after stop
#
# Connects to:
#   evaluator.cr - the code under test
#   dsl.cr - writes some of the policies
#   daemon.cr (support) - has the other policies and the credentials
# ===================

require "../../spec_helper"
require "../../support/daemon"
require "../../../src/cre/policy/evaluator"
require "../../../src/cre/policy/dsl"
require "../../../src/cre/persistence/sqlite/sqlite_persistence"

include CRE::Policy::Dsl

private BAD_ROW = "00000000-0000-4000-8000-000000000000"

private def fresh_persistence
  persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
  persist.migrate!
  persist
end

private def drain(ch : ::Channel(CRE::Events::Event)) : Array(CRE::Events::Event)
  out = [] of CRE::Events::Event
  loop do
    select
    when ev = ch.receive
      out << ev
    else
      break
    end
  end
  out
end

private def settle(bus : CRE::Engine::EventBus, duration : Time::Span = 0.1.seconds)
  sleep duration
end

private def events_at(policy : CRE::Policy::Policy, credential : CRE::Domain::Credential, *later : Time::Span) : Array(CRE::Events::Event)
  persist = fresh_persistence
  persist.credentials.insert(credential)
  bus = CRE::Engine::EventBus.new
  ch = bus.subscribe(buffer: 256)
  bus.run
  evaluator = CRE::Policy::Evaluator.new(bus, persist, [policy])
  now = Time.utc
  later.each { |span| evaluator.evaluate_all(now + span) }
  settle(bus)
  drain(ch)
ensure
  bus.try(&.stop)
  persist.try(&.close)
end

describe CRE::Policy::Evaluator do
  before_each { CRE::Policy.clear_registry! }

  it "publishes PolicyViolation + RotationScheduled when overdue with rotate_immediately" do
    policy "test-rotate" do
      match(&.kind.env_file?)
      max_age 7.days
      enforce :rotate_immediately
    end

    persist = fresh_persistence
    persist.credentials.insert(
      CRE::Domain::Credential.new(
        id: UUID.random, external_id: "x",
        kind: CRE::Domain::CredentialKind::EnvFile,
        name: "n", tags: {} of String => String,
        created_at: Time.utc - 30.days,
        updated_at: Time.utc - 30.days,
      )
    )

    bus = CRE::Engine::EventBus.new
    ch = bus.subscribe(buffer: 256, overflow: CRE::Engine::EventBus::Overflow::Block)
    bus.run

    CRE::Policy::Evaluator.new(bus, persist).evaluate_all
    settle(bus)

    events = drain(ch)
    types = events.map(&.class.name)
    types.should contain "CRE::Events::PolicyViolation"
    types.should contain "CRE::Events::RotationScheduled"
  ensure
    bus.try(&.stop)
    persist.try(&.close)
  end

  it "publishes AlertRaised for notify_only action" do
    policy "test-notify" do
      match(&.kind.env_file?)
      max_age 7.days
      enforce :notify_only
    end

    persist = fresh_persistence
    persist.credentials.insert(
      CRE::Domain::Credential.new(
        id: UUID.random, external_id: "y",
        kind: CRE::Domain::CredentialKind::EnvFile,
        name: "n", tags: {} of String => String,
        created_at: Time.utc - 30.days, updated_at: Time.utc - 30.days,
      )
    )

    bus = CRE::Engine::EventBus.new
    ch = bus.subscribe(buffer: 256, overflow: CRE::Engine::EventBus::Overflow::Block)
    bus.run

    CRE::Policy::Evaluator.new(bus, persist).evaluate_all
    settle(bus)

    events = drain(ch)
    types = events.map(&.class.name)
    types.should contain "CRE::Events::PolicyViolation"
    types.should contain "CRE::Events::AlertRaised"
    types.should_not contain "CRE::Events::RotationScheduled"
  ensure
    bus.try(&.stop)
    persist.try(&.close)
  end

  it "does not fire for fresh credentials" do
    policy "test-fresh" do
      match(&.kind.env_file?)
      max_age 30.days
      enforce :rotate_immediately
    end

    persist = fresh_persistence
    persist.credentials.insert(
      CRE::Domain::Credential.new(
        id: UUID.random, external_id: "f",
        kind: CRE::Domain::CredentialKind::EnvFile,
        name: "n", tags: {} of String => String,
      )
    )

    bus = CRE::Engine::EventBus.new
    ch = bus.subscribe(buffer: 256, overflow: CRE::Engine::EventBus::Overflow::Block)
    bus.run

    CRE::Policy::Evaluator.new(bus, persist).evaluate_all
    settle(bus)

    drain(ch).should be_empty
  ensure
    bus.try(&.stop)
    persist.try(&.close)
  end

  it "skips policies that don't match the credential" do
    policy "github-only" do
      match(&.kind.github_pat?)
      max_age 7.days
      enforce :rotate_immediately
    end

    persist = fresh_persistence
    persist.credentials.insert(
      CRE::Domain::Credential.new(
        id: UUID.random, external_id: "envx",
        kind: CRE::Domain::CredentialKind::EnvFile,
        name: "n", tags: {} of String => String,
        updated_at: Time.utc - 30.days,
      )
    )

    bus = CRE::Engine::EventBus.new
    ch = bus.subscribe(buffer: 256, overflow: CRE::Engine::EventBus::Overflow::Block)
    bus.run

    CRE::Policy::Evaluator.new(bus, persist).evaluate_all
    settle(bus)

    drain(ch).should be_empty
  ensure
    bus.try(&.stop)
    persist.try(&.close)
  end

  describe "reporting" do
    it "warns once a credential is older than warn_at" do
      policy = DaemonSpec.policy(&.warn_at(25.days))
      credential = DaemonSpec.credential(age: 27.days)

      events = events_at(policy, credential, 0.hours)

      events.map(&.class).should eq [CRE::Events::AlertRaised]
      alert = events.first.as(CRE::Events::AlertRaised)
      alert.severity.should eq CRE::Events::Severity::Warn
      alert.message.should contain credential.id.to_s
      alert.message.should contain (credential.created_at + 30.days).to_rfc3339
      events_at(policy, DaemonSpec.credential(age: 24.days), 0.hours).should be_empty
    end

    {
      "a credential that is due soon"            => {DaemonSpec.policy(&.warn_at(25.days)), 27.days, CRE::Events::AlertRaised},
      "a violation"                              => {DaemonSpec.policy(action: :notify_only), 40.days, CRE::Events::PolicyViolation},
      "a violation whose rotation does not work" => {DaemonSpec.policy, 40.days, CRE::Events::PolicyViolation},
    }.each do |finding, (policy, age, report)|
      it "repeats #{finding} once a day, not on every tick" do
        hours = {0, 1, 23, 24, 25, 47, 48}.map(&.hours)
        events_at(policy, DaemonSpec.credential(age: age), *hours).map(&.class).count(report).should eq 3
      end
    end

    it "schedules an overdue credential on every tick, because that is the retry" do
      events = events_at(DaemonSpec.policy, DaemonSpec.credential(age: 40.days), 0.minutes, 1.minute, 2.minutes)
      events.select(CRE::Events::RotationScheduled).size.should eq 3
    end

    {"an overdue" => 40.days, "a new" => 1.day}.each do |state, age|
      it "alerts once a day about #{state} credential that two policies match, and does not rotate it" do
        persist = fresh_persistence
        persist.credentials.insert(DaemonSpec.credential(age: age))
        bus = CRE::Engine::EventBus.new
        ch = bus.subscribe(buffer: 256)
        bus.run
        evaluator = CRE::Policy::Evaluator.new(bus, persist, [DaemonSpec.policy("a"), DaemonSpec.policy("b", 90.days)])

        {0, 1, 2}.each { |hour| evaluator.evaluate_all(Time.utc + hour.hours) }
        settle(bus)

        events = drain(ch)
        events.map(&.class).should eq [CRE::Events::AlertRaised]
        events.first.as(CRE::Events::AlertRaised).message.should contain "a, b"
      ensure
        bus.try(&.stop)
        persist.try(&.close)
      end
    end

    it "reports a violation again that came back within a day" do
      persist = fresh_persistence
      credential = DaemonSpec.credential
      persist.credentials.insert(credential)
      bus = CRE::Engine::EventBus.new
      ch = bus.subscribe(buffer: 256)
      bus.run
      evaluator = CRE::Policy::Evaluator.new(bus, persist, [DaemonSpec.policy(action: :notify_only)])
      set_rotated = ->(time : Time) { persist.db.exec("UPDATE credentials SET last_rotated_at = ?", time.to_rfc3339) }

      evaluator.evaluate_all
      set_rotated.call(Time.utc)
      evaluator.evaluate_all
      set_rotated.call(Time.utc - 31.days)
      evaluator.evaluate_all
      settle(bus)

      drain(ch).select(CRE::Events::PolicyViolation).size.should eq 2
    ensure
      bus.try(&.stop)
      persist.try(&.close)
    end
  end

  describe "running on scheduler ticks" do
    {
      "a credential row that cannot be parsed" => {
        "INSERT INTO credentials (id, external_id, kind, name, tags, created_at, updated_at) VALUES ('#{BAD_ROW}', 'bad', 'EnvFile', 'bad', '{\"bytes\":32}', '2020-01-01T00:00:00Z', '2020-01-01T00:00:00Z')",
        "DELETE FROM credentials WHERE id = '#{BAD_ROW}'",
      },
      "a database it could not query for a while" => {
        "ALTER TABLE credentials RENAME TO credentials_away",
        "ALTER TABLE credentials_away RENAME TO credentials",
      },
    }.each do |trouble, (cause, cure)|
      it "keeps scheduling after #{trouble}" do
        policy "rotate-weekly" do
          match { |_c| true }
          max_age 7.days
          enforce :rotate_immediately
        end
        persist = fresh_persistence
        healthy = CRE::Domain::Credential.new(
          id: UUID.random, external_id: "healthy", kind: :env_file, name: "n",
          tags: {} of String => String, created_at: Time.utc - 30.days,
        )
        persist.credentials.insert(healthy)

        bus = CRE::Engine::EventBus.new
        ch = bus.subscribe(buffer: 256)
        evaluator = CRE::Policy::Evaluator.new(bus, persist)
        evaluator.start
        bus.run
        scheduled = -> do
          bus.publish CRE::Events::SchedulerTick.new
          settle(bus)
          drain(ch).select(CRE::Events::RotationScheduled).map(&.credential_id)
        end

        scheduled.call.should eq [healthy.id]
        persist.db.exec(cause)
        scheduled.call
        persist.db.exec(cure)
        scheduled.call.should eq [healthy.id]
      ensure
        evaluator.try(&.stop)
        bus.try(&.stop)
        persist.try(&.close)
      end
    end

    it "does not hold up the bus, however many credentials are overdue and ticks come meanwhile" do
      overdue = 100
      DaemonSpec.database do |persist|
        overdue.times { persist.credentials.insert(DaemonSpec.credential) }
        bus = CRE::Engine::EventBus.new(inbox_capacity: 8, block_send_timeout: 1.hour)
        ch = bus.subscribe(buffer: overdue * 4)
        evaluator = CRE::Policy::Evaluator.new(bus, persist, [DaemonSpec.policy])
        evaluator.start
        bus.run

        4.times { bus.publish CRE::Events::SchedulerTick.new }

        scheduled = 0
        first_tick_and_the_one_that_waits = 2
        DaemonSpec.wait_until do
          scheduled += drain(ch).select(CRE::Events::RotationScheduled).size
          scheduled == overdue * first_tick_and_the_one_that_waits
        end
      ensure
        evaluator.try(&.stop)
        bus.try(&.stop)
      end
    end

    it "publishes nothing more once it has stopped, even if that was in the middle of an evaluation" do
      DaemonSpec.database do |persist|
        10.times { persist.credentials.insert(DaemonSpec.credential) }
        bus = CRE::Engine::EventBus.new
        events = bus.subscribe
        evaluator = CRE::Policy::Evaluator.new(bus, persist, [DaemonSpec.policy])
        evaluator.start
        bus.run
        bus.publish CRE::Events::SchedulerTick.new
        until events.receive.is_a?(CRE::Events::PolicyViolation)
        end

        evaluator.stop
        bus.publish CRE::Events::ShutdownRequested.new

        settle(bus)
        drain(events).map(&.class).should eq [CRE::Events::RotationScheduled, CRE::Events::ShutdownRequested]
      ensure
        evaluator.try(&.stop)
        bus.try(&.stop)
      end
    end

    it "goes on enforcing the other credentials while a row cannot be parsed" do
      policy "rotate-weekly" do
        match { |_c| true }
        max_age 7.days
        enforce :rotate_immediately
      end
      persist = fresh_persistence
      persist.db.exec("INSERT INTO credentials (id, external_id, kind, name, created_at, updated_at) VALUES ('#{BAD_ROW}', 'bad', 'NoSuchKind', 'bad', '2020-01-01T00:00:00Z', '2020-01-01T00:00:00Z')")
      healthy = CRE::Domain::Credential.new(
        id: UUID.random, external_id: "healthy", kind: :env_file, name: "n",
        tags: {} of String => String, created_at: Time.utc - 30.days,
      )
      persist.credentials.insert(healthy)
      bus = CRE::Engine::EventBus.new
      ch = bus.subscribe(buffer: 256)
      bus.run

      CRE::Policy::Evaluator.new(bus, persist).evaluate_all
      settle(bus)

      drain(ch).select(CRE::Events::RotationScheduled).map(&.credential_id).should eq [healthy.id]
    ensure
      bus.try(&.stop)
      persist.try(&.close)
    end
  end
end
