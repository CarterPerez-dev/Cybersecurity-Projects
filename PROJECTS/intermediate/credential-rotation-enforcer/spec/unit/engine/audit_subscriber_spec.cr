# ===================
# ©AngelaMos | 2026
# audit_subscriber_spec.cr
#
# Tests for writing events to the audit log
#
# A write that fails ends the whole spec run, unless the test has set
# CRE_AUDIT_FAILURE_MODE to warn before.
#
# Tests:
#   No event is lost, even if a write takes longer than the bus would wait
#   The log keeps up with a fiber that publishes without a pause
#   An event becomes an entry with its type and its credential
#   A log that refuses writes raises one alert per outage, with a reason
#
# Connects to:
#   audit_subscriber.cr - the code under test
#   event_bus.cr, audit_log.cr - where the events come from and where they go
#   daemon.cr (support) - wait_until waits for an entry
# ===================

require "../../spec_helper"
require "../../support/daemon"
require "../../../src/cre/engine/event_bus"
require "../../../src/cre/engine/subscribers/audit_subscriber"
require "../../../src/cre/audit/audit_log"
require "../../../src/cre/persistence/sqlite/sqlite_persistence"
require "../../../src/cre/events/credential_events"

private class StalledAuditLog < CRE::Audit::AuditLog
  @stall : Time::Span = 100.milliseconds

  def append(event_type : String, actor : String, target_id : UUID?, payload : Hash) : CRE::Persistence::AuditEntry
    sleep @stall
    @stall = Time::Span.zero
    super
  end
end

private class UnreachableAuditLog < CRE::Audit::AuditLog
  def append(event_type : String, actor : String, target_id : UUID?, payload : Hash) : CRE::Persistence::AuditEntry
    raise DB::PoolRetryAttemptsExceeded.new
  end
end

describe CRE::Engine::Subscribers::AuditSubscriber do
  it "gives a reason for a failed write even when the error has no message" do
    ENV["CRE_AUDIT_FAILURE_MODE"] = "warn"
    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
    bus = CRE::Engine::EventBus.new
    alerts = bus.subscribe(&.is_a?(CRE::Events::AlertRaised))
    sub = CRE::Engine::Subscribers::AuditSubscriber.new(bus, UnreachableAuditLog.new(persist, Bytes.new(32, 1_u8)))
    sub.start
    bus.run

    bus.publish(CRE::Events::RotationCompleted.new(UUID.random, UUID.random))

    alerts.receive.as(CRE::Events::AlertRaised).message.should contain "DB::PoolRetryAttemptsExceeded"
    bus.publish(CRE::Events::ShutdownRequested.new)
    sub.await_drain(5.seconds).should be_true
  ensure
    ENV.delete("CRE_AUDIT_FAILURE_MODE")
    bus.try(&.stop)
    sub.try(&.stop)
    persist.try(&.close)
  end

  it "writes every event, however long one write takes" do
    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
    persist.migrate!
    bus = CRE::Engine::EventBus.new(block_send_timeout: 5.milliseconds)
    sub = CRE::Engine::Subscribers::AuditSubscriber.new(bus, StalledAuditLog.new(persist, Bytes.new(32, 1_u8)))
    sub.start
    bus.run

    300.times { bus.publish(CRE::Events::RotationCompleted.new(UUID.random, UUID.random)) }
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
    sub = CRE::Engine::Subscribers::AuditSubscriber.new(bus, CRE::Audit::AuditLog.new(persist, Bytes.new(32, 1_u8)))
    sub.start
    bus.run

    1.upto(20) do |published|
      bus.publish(CRE::Events::RotationCompleted.new(UUID.random, UUID.random))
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
    sub = CRE::Engine::Subscribers::AuditSubscriber.new(bus, log)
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

  it "writes multiple event types correctly" do
    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
    persist.migrate!
    log = CRE::Audit::AuditLog.new(persist, Bytes.new(32, 0_u8), 1, 1024)
    bus = CRE::Engine::EventBus.new
    sub = CRE::Engine::Subscribers::AuditSubscriber.new(bus, log)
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
    ENV["CRE_AUDIT_FAILURE_MODE"] = "warn"
    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
    persist.migrate!
    bus = CRE::Engine::EventBus.new
    events = bus.subscribe
    sub = CRE::Engine::Subscribers::AuditSubscriber.new(bus, CRE::Audit::AuditLog.new(persist, Bytes.new(32, 1_u8)))
    sub.start
    bus.run
    write = ->(times : Int32) do
      times.times { bus.publish(CRE::Events::RotationCompleted.new(UUID.random, UUID.random)) }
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
    ENV.delete("CRE_AUDIT_FAILURE_MODE")
    bus.try(&.stop)
    sub.try(&.stop)
    persist.try(&.close) rescue nil
  end
end
