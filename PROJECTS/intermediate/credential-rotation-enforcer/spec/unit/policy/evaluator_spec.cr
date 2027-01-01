# ===================
# ©AngelaMos | 2026
# evaluator_spec.cr
#
# Tests for the policy evaluator, called directly and run by ticks
#
# Tests:
#   An overdue credential is a violation, with a rotation or with an alert
#   A policy leaves every credential alone that it does not match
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

require "log/spec"
require "../../spec_helper"
require "../../support/daemon"
require "../../../src/cre/policy/evaluator"
require "../../../src/cre/policy/dsl"
require "../../../src/cre/persistence/sqlite/sqlite_persistence"

include CRE::Policy::Dsl

private BAD_ROW = "00000000-0000-4000-8000-000000000000"

private def events_at(policies : Array(CRE::Policy::Policy), credential : CRE::Domain::Credential, *later : Time::Span) : Array(CRE::Events::Event)
  DaemonSpec.database(credential) do |persist|
    bus = CRE::Engine::EventBus.new
    events = bus.subscribe(buffer: 256)
    bus.run
    evaluator = CRE::Policy::Evaluator.new(bus, persist, policies)
    now = Time.utc
    later.each { |span| evaluator.evaluate_all(now + span) }
    return DaemonSpec.published(bus, events)
  ensure
    bus.try(&.stop)
  end
  raise "unreachable"
end

describe CRE::Policy::Evaluator do
  before_each { CRE::Policy.clear_registry! }
  after_each { CRE::Policy.clear_registry! }

  it "publishes PolicyViolation + RotationScheduled when overdue with rotate_immediately" do
    policy "test-rotate" do
      match(&.kind.env_file?)
      max_age 7.days
      enforce :rotate_immediately
    end

    events = events_at(CRE::Policy.registry, DaemonSpec.credential(age: 30.days), 0.hours)

    events.map(&.class).should eq [CRE::Events::PolicyViolation, CRE::Events::RotationScheduled]
  end

  it "publishes AlertRaised for notify_only action" do
    policy "test-notify" do
      match(&.kind.env_file?)
      max_age 7.days
      enforce :notify_only
    end

    events = events_at(CRE::Policy.registry, DaemonSpec.credential(age: 30.days), 0.hours)

    events.map(&.class).should eq [CRE::Events::PolicyViolation, CRE::Events::AlertRaised]
  end

  it "does not fire for fresh credentials" do
    events_at([DaemonSpec.policy], DaemonSpec.credential(age: 1.day), 0.hours).should be_empty
  end

  it "leaves an overdue credential alone that the policy does not match" do
    policy "github-only" do
      match(&.kind.github_pat?)
      max_age 7.days
      enforce :rotate_immediately
    end
    overdue = DaemonSpec.credential(age: 30.days)

    events_at(CRE::Policy.registry, overdue, 0.hours).should be_empty
    events_at(CRE::Policy.registry, overdue.copy_with(kind: CRE::Domain::CredentialKind::GithubPat), 0.hours).should_not be_empty
  end

  describe "reporting" do
    it "warns once a credential is older than warn_at" do
      policy = DaemonSpec.policy(&.warn_at(25.days))
      credential = DaemonSpec.credential(age: 27.days)

      events = events_at([policy], credential, 0.hours)

      events.map(&.class).should eq [CRE::Events::AlertRaised]
      alert = events.first.as(CRE::Events::AlertRaised)
      alert.severity.should eq CRE::Events::Severity::Warn
      alert.message.should contain credential.id.to_s
      alert.message.should contain (credential.created_at + 30.days).to_rfc3339
      events_at([policy], DaemonSpec.credential(age: 24.days), 0.hours).should be_empty
    end

    {
      "a credential that is due soon"            => {DaemonSpec.policy(&.warn_at(25.days)), 27.days, CRE::Events::AlertRaised},
      "a violation"                              => {DaemonSpec.policy(action: :notify_only), 40.days, CRE::Events::PolicyViolation},
      "a violation whose rotation does not work" => {DaemonSpec.policy, 40.days, CRE::Events::PolicyViolation},
    }.each do |finding, (policy, age, report)|
      it "repeats #{finding} once a day, not on every tick" do
        hours = {0, 1, 23, 24, 25, 47, 48}.map(&.hours)
        events_at([policy], DaemonSpec.credential(age: age), *hours).map(&.class).count(report).should eq 3
      end
    end

    it "schedules an overdue credential on every tick, because that is the retry" do
      events = events_at([DaemonSpec.policy], DaemonSpec.credential(age: 40.days), 0.minutes, 1.minute, 2.minutes)
      events.select(CRE::Events::RotationScheduled).size.should eq 3
    end

    {"an overdue" => 40.days, "a new" => 1.day}.each do |state, age|
      it "alerts once a day about #{state} credential that two policies match, and does not rotate it" do
        policies = [DaemonSpec.policy("a"), DaemonSpec.policy("b", 90.days)]

        events = events_at(policies, DaemonSpec.credential(age: age), 0.hours, 1.hour, 2.hours)

        events.map(&.class).should eq [CRE::Events::AlertRaised]
        events.first.as(CRE::Events::AlertRaised).message.should contain "a, b"
      end
    end

    it "reports a violation again that came back within a day" do
      DaemonSpec.database(DaemonSpec.credential) do |persist|
        bus = CRE::Engine::EventBus.new
        events = bus.subscribe(buffer: 256)
        bus.run
        evaluator = CRE::Policy::Evaluator.new(bus, persist, [DaemonSpec.policy(action: :notify_only)])
        set_rotated = ->(time : Time) { persist.db.exec("UPDATE credentials SET last_rotated_at = ?", time.to_rfc3339) }

        evaluator.evaluate_all
        set_rotated.call(Time.utc)
        evaluator.evaluate_all
        set_rotated.call(Time.utc - 31.days)
        evaluator.evaluate_all

        DaemonSpec.published(bus, events).select(CRE::Events::PolicyViolation).size.should eq 2
      ensure
        bus.try(&.stop)
      end
    end
  end

  describe "running on scheduler ticks" do
    {
      "a credential row that cannot be parsed" => {
        "INSERT INTO credentials (id, external_id, kind, name, tags, created_at, updated_at) VALUES ('#{BAD_ROW}', 'bad', 'EnvFile', 'bad', '{\"bytes\":32}', '2020-01-01T00:00:00Z', '2020-01-01T00:00:00Z')",
        "DELETE FROM credentials WHERE id = '#{BAD_ROW}'",
        "cre.credentials",
      },
      "a database it could not query for a while" => {
        "ALTER TABLE credentials RENAME TO credentials_away",
        "ALTER TABLE credentials_away RENAME TO credentials",
        "cre.policy.evaluator",
      },
    }.each do |trouble, (cause, cure, complains)|
      it "keeps scheduling after #{trouble}" do
        healthy = DaemonSpec.credential(age: 40.days)
        DaemonSpec.database(healthy) do |persist|
          bus = CRE::Engine::EventBus.new
          events = bus.subscribe(buffer: 256)
          evaluator = CRE::Policy::Evaluator.new(bus, persist, [DaemonSpec.policy])
          evaluator.start
          bus.run
          tick = -> { bus.publish CRE::Events::SchedulerTick.new }

          tick.call
          DaemonSpec.wait_for(CRE::Events::RotationScheduled, events).credential_id.should eq healthy.id

          persist.db.exec(cause)
          Log.capture(complains) do |logged|
            tick.call
            DaemonSpec.wait_until { !logged.@entries.empty? }
          end
          DaemonSpec.published(bus, events)

          persist.db.exec(cure)
          tick.call
          DaemonSpec.wait_for(CRE::Events::RotationScheduled, events).credential_id.should eq healthy.id
        ensure
          evaluator.try(&.stop)
          bus.try(&.stop)
        end
      end
    end

    it "does not hold up the bus, however many credentials are overdue and ticks come meanwhile" do
      overdue = 100
      DaemonSpec.database do |persist|
        overdue.times { persist.credentials.insert(DaemonSpec.credential) }
        bus = CRE::Engine::EventBus.new(inbox_capacity: 8, block_send_timeout: 1.hour)
        scheduled = 0
        bus.subscribe do |event|
          scheduled += 1 if event.is_a?(CRE::Events::RotationScheduled)
          false
        end
        evaluator = CRE::Policy::Evaluator.new(bus, persist, [DaemonSpec.policy])
        evaluator.start
        bus.run

        4.times { bus.publish CRE::Events::SchedulerTick.new }

        first_tick_and_the_one_that_waits = 2
        DaemonSpec.wait_until { scheduled == overdue * first_tick_and_the_one_that_waits }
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
        DaemonSpec.wait_for(CRE::Events::PolicyViolation, events)

        evaluator.stop

        DaemonSpec.published(bus, events).map(&.class).should eq [CRE::Events::RotationScheduled]
      ensure
        evaluator.try(&.stop)
        bus.try(&.stop)
      end
    end

    it "goes on enforcing the other credentials while a row cannot be parsed" do
      healthy = DaemonSpec.credential(age: 40.days)
      DaemonSpec.database(healthy) do |persist|
        persist.db.exec("INSERT INTO credentials (id, external_id, kind, name, created_at, updated_at) VALUES ('#{BAD_ROW}', 'bad', 'NoSuchKind', 'bad', '2020-01-01T00:00:00Z', '2020-01-01T00:00:00Z')")
        bus = CRE::Engine::EventBus.new
        events = bus.subscribe(buffer: 256)
        bus.run

        CRE::Policy::Evaluator.new(bus, persist, [DaemonSpec.policy]).evaluate_all

        DaemonSpec.published(bus, events).select(CRE::Events::RotationScheduled).map(&.credential_id).should eq [healthy.id]
      ensure
        bus.try(&.stop)
      end
    end
  end
end
