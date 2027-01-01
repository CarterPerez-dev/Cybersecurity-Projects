# ===================
# ©AngelaMos | 2026
# audit_subscriber_spec.cr
#
# Tests for writing events to the audit log
#
# A write that fails ends the whole spec run, unless the subscriber was made
# with the failure mode warn.
#
# Tests:
#   No event is lost, even if a write takes longer than the bus would wait
#   The log keeps up with a fiber that publishes without a pause
#   An event becomes an entry with its type, its credential and its time
#   A log that refuses writes raises one alert per outage, with a reason
#   That alert gets out even if the bus is full when the write fails
#   An end that is missing in the log is written 15 minutes later, not before
#   It gets the time of the rotation, and raises one alert if Inconsistent
#   That alert is in the log before the end, and the end not without the alert
#   If the log refuses them, they are written once the log works again
#   Failing to look for such rotations does not end the process
#
# Connects to:
#   audit_subscriber.cr - the code under test
#   event_bus.cr, audit_log.cr - where the events come from and where they go
#   rotations_repo.cr (sqlite) - has the rotations without an entry
#   daemon.cr (support) - wait_until waits for an entry
# ===================

require "../../spec_helper"
require "../../support/daemon"
require "../../../src/cre/engine/event_bus"
require "../../../src/cre/engine/subscribers/audit_subscriber"
require "../../../src/cre/audit/audit_log"
require "../../../src/cre/persistence/sqlite/sqlite_persistence"
require "../../../src/cre/events/credential_events"

private alias AuditSubscriber = CRE::Engine::Subscribers::AuditSubscriber

private class StalledAuditLog < CRE::Audit::AuditLog
  @stall : Time::Span = 100.milliseconds

  def append(event_type : String, actor : String, target_id : UUID?, payload : Hash, occurred_at : Time = Time.utc) : CRE::Persistence::AuditEntry
    sleep @stall
    @stall = Time::Span.zero
    super
  end
end

private class UnreachableAuditLog < CRE::Audit::AuditLog
  def append(event_type : String, actor : String, target_id : UUID?, payload : Hash, occurred_at : Time = Time.utc) : CRE::Persistence::AuditEntry
    raise DB::PoolRetryAttemptsExceeded.new
  end
end

private class GatedAuditLog < CRE::Audit::AuditLog
  getter gate = ::Channel(Nil).new

  def append(event_type : String, actor : String, target_id : UUID?, payload : Hash, occurred_at : Time = Time.utc) : CRE::Persistence::AuditEntry
    return super if @gate.closed?
    @gate.receive?
    raise "disk full"
  end
end

private def rotation_completed : CRE::Events::RotationCompleted
  CRE::Events::RotationCompleted.new(UUID.random, UUID.random)
end

private def ended_rotation(persist, state : CRE::Persistence::RotationState, ago : Time::Span, reason : String? = nil, channels = [] of CRE::Policy::Channel) : CRE::Persistence::RotationRecord
  ended_at = Time.utc.at_beginning_of_second - ago
  rotation = CRE::Persistence::RotationRecord.new(
    id: UUID.random, credential_id: UUID.random, rotator_kind: :env_file, state: :generating,
    started_at: ended_at - 1.hour, completed_at: nil, failure_reason: nil, channels: channels,
  )
  persist.rotations.insert(rotation)
  persist.rotations.update_state(rotation.id, state, reason)
  persist.db.exec("UPDATE rotations SET completed_at = ? WHERE id = ?", ended_at.to_rfc3339, rotation.id.to_s)
  rotation.copy_with(state: state, completed_at: ended_at, failure_reason: reason)
end

private def with_subscriber(persist, failure_mode : AuditSubscriber::FailureMode = :panic, & : CRE::Engine::EventBus, Proc(Nil) ->) : Nil
  bus = CRE::Engine::EventBus.new
  sub = AuditSubscriber.new(bus, CRE::Audit::AuditLog.new(persist, Bytes.new(32, 1_u8)), persist.rotations, failure_mode)
  sub.start
  bus.run
  catch_up = -> do
    bus.publish(CRE::Events::ShutdownRequested.new)
    sub.await_drain(DaemonSpec::PATIENCE).should be_true
  end
  yield bus, catch_up
ensure
  bus.try(&.stop)
  sub.try(&.stop)
end

private def entries(persist) : Array({String, Time, Hash(String, String)})
  persist.audit.range(1_i64, persist.audit.latest_seq).map do |entry|
    {entry.event_type, entry.occurred_at, Hash(String, String).from_json(JSON.parse(entry.payload)["payload"].to_json)}
  end
end

private def publish_until_nobody_can(bus : CRE::Engine::EventBus) : Nil
  published = 0
  spawn do
    loop do
      bus.publish(rotation_completed)
      published += 1
    end
  rescue CRE::Engine::EventBus::Closed
  end
  last_look = 0
  DaemonSpec.wait_until do
    before, last_look = last_look, published
    bus.full? && published == before
  end
end

describe AuditSubscriber do
  it "gives a reason for a failed write even when the error has no message" do
    DaemonSpec.database do |persist|
      bus = CRE::Engine::EventBus.new
      alerts = bus.subscribe(&.is_a?(CRE::Events::AlertRaised))
      sub = AuditSubscriber.new(bus, UnreachableAuditLog.new(persist, Bytes.new(32, 1_u8)), persist.rotations, :warn)
      sub.start
      bus.run

      bus.publish(rotation_completed)

      DaemonSpec.wait_for(CRE::Events::AlertRaised, alerts).message.should contain "DB::PoolRetryAttemptsExceeded"
      bus.publish(CRE::Events::ShutdownRequested.new)
      sub.await_drain(5.seconds).should be_true
    ensure
      bus.try(&.stop)
      sub.try(&.stop)
    end
  end

  it "raises its alert even if nobody can publish before it reads on" do
    DaemonSpec.database do |persist|
      bus = CRE::Engine::EventBus.new(inbox_capacity: 1)
      alerts = bus.subscribe(&.is_a?(CRE::Events::AlertRaised))
      log = GatedAuditLog.new(persist, Bytes.new(32, 1_u8))
      sub = AuditSubscriber.new(bus, log, persist.rotations, :warn)
      sub.start
      bus.run
      publish_until_nobody_can(bus)

      log.gate.close

      DaemonSpec.wait_for(CRE::Events::AlertRaised, alerts)
    ensure
      log.try(&.gate.close)
      bus.try(&.stop)
      sub.try(&.stop)
    end
  end

  it "writes every event, however long one write takes" do
    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
    persist.migrate!
    bus = CRE::Engine::EventBus.new(block_send_timeout: 5.milliseconds)
    sub = AuditSubscriber.new(bus, StalledAuditLog.new(persist, Bytes.new(32, 1_u8)), persist.rotations)
    sub.start
    bus.run

    300.times { bus.publish(rotation_completed) }
    bus.publish(CRE::Events::ShutdownRequested.new)

    sub.await_drain(10.seconds).should be_true
    persist.audit.count.should eq 300
  ensure
    bus.try(&.stop)
    sub.try(&.stop)
    persist.try(&.close)
  end

  it "keeps up with a fiber that publishes without a pause" do
    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
    persist.migrate!
    bus = CRE::Engine::EventBus.new
    sub = AuditSubscriber.new(bus, CRE::Audit::AuditLog.new(persist, Bytes.new(32, 1_u8)), persist.rotations)
    sub.start
    bus.run

    1.upto(20) do |published|
      bus.publish(rotation_completed)
      persist.audit.count.should eq published
    end
  ensure
    bus.try(&.stop)
    sub.try(&.stop)
    persist.try(&.close)
  end

  it "writes RotationCompleted events to the audit log" do
    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
    persist.migrate!
    log = CRE::Audit::AuditLog.new(persist, Bytes.new(32, 0_u8), 1, 1024)

    bus = CRE::Engine::EventBus.new
    sub = AuditSubscriber.new(bus, log, persist.rotations)
    sub.start
    bus.run

    cred_id = UUID.random
    rot_id = UUID.random
    bus.publish(CRE::Events::RotationCompleted.new(cred_id, rot_id))

    DaemonSpec.wait_until { persist.audit.latest_seq == 1 }
    entry = persist.audit.range(1_i64, 1_i64).first
    entry.event_type.should eq "rotation.completed"
    entry.target_id.should eq cred_id
  ensure
    bus.try(&.stop)
    sub.try(&.stop)
    persist.try(&.close)
  end

  it "dates an entry with the time of its event, however long that had to wait" do
    DaemonSpec.database do |persist|
      bus = CRE::Engine::EventBus.new
      sub = AuditSubscriber.new(bus, CRE::Audit::AuditLog.new(persist, Bytes.new(32, 1_u8)), persist.rotations)
      sub.start
      bus.run
      event = rotation_completed
      DaemonSpec.wait_until { Time.utc - event.occurred_at > 1.millisecond }

      bus.publish(event)

      DaemonSpec.wait_until { persist.audit.latest_seq == 1 }
      persist.audit.newest.not_nil!.occurred_at.should be_close(event.occurred_at, 1.microsecond)
    ensure
      bus.try(&.stop)
      sub.try(&.stop)
    end
  end

  it "writes multiple event types correctly" do
    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
    persist.migrate!
    log = CRE::Audit::AuditLog.new(persist, Bytes.new(32, 0_u8), 1, 1024)
    bus = CRE::Engine::EventBus.new
    sub = AuditSubscriber.new(bus, log, persist.rotations)
    sub.start
    bus.run

    cred_id = UUID.random
    bus.publish(CRE::Events::PolicyViolation.new(cred_id, "test-policy", "stale"))
    bus.publish(CRE::Events::RotationFailed.new(cred_id, UUID.random, "denied"))

    DaemonSpec.wait_until { persist.audit.latest_seq == 2 }
    entries = persist.audit.range(1_i64, 2_i64)
    entries.map(&.event_type).should eq ["policy.violation", "rotation.failed"]
    log.verify_chain.should be_true
  ensure
    bus.try(&.stop)
    sub.try(&.stop)
    persist.try(&.close)
  end

  it "raises one alert for an audit log that refuses writes, when it is told not to stop then" do
    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
    persist.migrate!
    bus = CRE::Engine::EventBus.new
    events = bus.subscribe
    sub = AuditSubscriber.new(bus, CRE::Audit::AuditLog.new(persist, Bytes.new(32, 1_u8)), persist.rotations, :warn)
    sub.start
    bus.run
    write = ->(times : Int32) do
      times.times { bus.publish(rotation_completed) }
      bus.publish(CRE::Events::ShutdownRequested.new)
      sub.await_drain(5.seconds).should be_true
    end
    fail_twice = -> do
      persist.db.exec("CREATE TRIGGER disk_full BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'disk full'); END")
      write.call(2)
      write.call(0)
      persist.db.exec("DROP TRIGGER disk_full")
    end

    fail_twice.call
    write.call(1)
    fail_twice.call

    alerts = [] of String
    bus.stop
    while event = events.receive?
      alerts << event.message if event.is_a?(CRE::Events::AlertRaised)
    end
    alerts.size.should eq 2
    alerts.first.should contain "disk full"
  ensure
    bus.try(&.stop)
    sub.try(&.stop)
    persist.try(&.close) rescue nil
  end

  describe "for a rotation whose end is missing in the log" do
    it "writes the entry when it starts, with the time at which the rotation ended" do
      DaemonSpec.database do |persist|
        completed = ended_rotation(persist, :completed, ago: 20.minutes)
        failed = ended_rotation(persist, :failed, ago: 16.minutes, reason: "denied")

        with_subscriber(persist) { |_, catch_up| catch_up.call }

        entries(persist).should eq [
          {"rotation.completed", completed.completed_at, {"rotation_id" => completed.id.to_s}},
          {"rotation.failed", failed.completed_at, {"rotation_id" => failed.id.to_s, "reason" => "denied"}},
        ]
        persist.rotations.unrecorded.should be_empty
      end
    end

    it "looks for one on every tick, and leaves the end of the last minutes to the process that ran the rotation" do
      DaemonSpec.database do |persist|
        with_subscriber(persist) do |bus, catch_up|
          catch_up.call
          ended_rotation(persist, :completed, ago: 16.minutes)
          recent = ended_rotation(persist, :completed, ago: 14.minutes)

          bus.publish(CRE::Events::SchedulerTick.new)
          catch_up.call

          persist.rotations.unrecorded.map(&.id).should eq [recent.id]
          persist.audit.latest_seq.should eq 1
        end
      end
    end

    it "writes no second entry once the log has the end of the rotation" do
      DaemonSpec.database do |persist|
        with_subscriber(persist) do |bus, catch_up|
          catch_up.call
          rotation = ended_rotation(persist, :completed, ago: 16.minutes)

          bus.publish(CRE::Events::RotationCompleted.new(rotation.credential_id, rotation.id))
          2.times { bus.publish(CRE::Events::SchedulerTick.new) }
          catch_up.call

          persist.audit.latest_seq.should eq 1
        end
      end
    end

    it "raises one alert if the rotation ended as Inconsistent, where its request allows that" do
      DaemonSpec.database do |persist|
        rotation = ended_rotation(persist, :inconsistent, ago: 16.minutes, reason: "interrupted while Applying", channels: [CRE::Policy::Channel::StructuredLog])

        with_subscriber(persist) do |bus, catch_up|
          events = bus.subscribe(&.is_a?(CRE::Events::AlertRaised | DaemonSpec::Marker))
          bus.publish(CRE::Events::SchedulerTick.new)
          catch_up.call

          alerts = DaemonSpec.published(bus, events).map(&.as(CRE::Events::AlertRaised))

          alerts.map(&.message).should eq ["rotation #{rotation.id} for credential #{rotation.credential_id} ended as Inconsistent: interrupted while Applying"]
          CRE::Policy::Channel.values.select { |channel| alerts.first.notifies?(channel) }.should eq [CRE::Policy::Channel::StructuredLog]
        end
      end
    end

    it "has that alert in the log before the end of the rotation, because nobody looks at it again after that" do
      DaemonSpec.database do |persist|
        rotation = ended_rotation(persist, :inconsistent, ago: 16.minutes, reason: "denied")

        with_subscriber(persist) do |bus, catch_up|
          bus.publish(CRE::Events::SchedulerTick.new)
          DaemonSpec.settle(bus)
          catch_up.call
        end

        alert, ending = entries(persist)
        alert[0].should eq "alert.raised"
        alert[2]["message"].should contain rotation.id.to_s
        ending.should eq({"rotation.failed", rotation.completed_at, {"rotation_id" => rotation.id.to_s, "reason" => "denied"}})
        persist.audit.count.should eq 2
      end
    end

    it "leaves the rotation for the next look when the log refuses its alert" do
      DaemonSpec.database do |persist|
        rotation = ended_rotation(persist, :inconsistent, ago: 16.minutes, reason: "denied")
        persist.db.exec("CREATE TRIGGER no_alerts BEFORE INSERT ON audit_events WHEN NEW.event_type = 'alert.raised' BEGIN SELECT RAISE(ABORT, 'disk full'); END")

        with_subscriber(persist, :warn) { |_, catch_up| catch_up.call }

        persist.rotations.unrecorded.map(&.id).should eq [rotation.id]
        persist.audit.count.should eq 0
      end
    end

    it "writes the entry and raises the alert once a log that has refused it works again" do
      DaemonSpec.database do |persist|
        rotation = ended_rotation(persist, :inconsistent, ago: 16.minutes, reason: "denied")
        persist.db.exec("CREATE TRIGGER disk_full BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'disk full'); END")

        with_subscriber(persist, :warn) do |bus, catch_up|
          events = bus.subscribe
          alerts_after_a_tick = -> do
            bus.publish(CRE::Events::SchedulerTick.new)
            catch_up.call
            DaemonSpec.published(bus, events).select(CRE::Events::AlertRaised).map(&.message)
          end

          alerts_after_a_tick.call.join.should contain "audit log write failed: disk full"
          alerts_after_a_tick.call.should be_empty

          persist.db.exec("DROP TRIGGER disk_full")
          alerts_after_a_tick.call.should eq ["rotation #{rotation.id} for credential #{rotation.credential_id} ended as Inconsistent: denied"]
          entries(persist).last[2].should eq({"rotation_id" => rotation.id.to_s, "reason" => "denied"})
        end
      end
    end

    it "goes on with the events if it cannot look for one" do
      DaemonSpec.database do |persist|
        persist.db.exec("ALTER TABLE rotations RENAME TO hidden")

        with_subscriber(persist) do |bus, catch_up|
          bus.publish(CRE::Events::PolicyViolation.new(UUID.random, "test-policy", "stale"))
          catch_up.call

          persist.audit.latest_seq.should eq 1
        end
      end
    end
  end
end
