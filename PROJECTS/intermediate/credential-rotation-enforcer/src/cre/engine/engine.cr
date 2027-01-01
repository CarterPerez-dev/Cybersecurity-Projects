# ===================
# ©AngelaMos | 2026
# engine.cr
#
# Event bus and audit log, started and stopped as one unit
#
# The audit subscriber is there before the bus runs, so it misses no event.
# drain waits until the log holds everything that was published before. After 30
# seconds it gives up and closes the bus, so that whoever waits for room on it
# comes to an end. stop drains once more and then closes the bus. Each returns
# false if the log did not catch up, and stop also if the log has lost an entry.
#
# Key exports:
#   Engine - start, drain and stop, with the bus and the audit log
#
# Connects to:
#   event_bus.cr, audit_log.cr - the two parts that it puts together
#   audit_subscriber.cr - writes the events and tells when it has caught up
#   daemon.cr, rotate.cr, tier_1.cr - run their rotations on an engine
# ===================

require "log"
require "./event_bus"
require "./subscribers/audit_subscriber"
require "../audit/audit_log"
require "../persistence/persistence"

module CRE::Engine
  class Engine
    Log = ::Log.for("cre.engine")

    DRAIN_LIMIT = 30.seconds

    getter bus : EventBus
    getter persistence : Persistence::Persistence
    getter audit_log : Audit::AuditLog

    @audit_subscriber : Subscribers::AuditSubscriber
    @started : Bool

    def initialize(
      @persistence : Persistence::Persistence,
      hmac_key : Bytes,
      audit_failure_mode : Subscribers::AuditSubscriber::FailureMode = :panic,
      @drain_limit : Time::Span = DRAIN_LIMIT,
    )
      @bus = EventBus.new
      @audit_log = Audit::AuditLog.new(@persistence, hmac_key)
      @audit_subscriber = Subscribers::AuditSubscriber.new(@bus, @audit_log, @persistence.rotations, audit_failure_mode)
      @started = false
    end

    def start : Nil
      raise "engine already started" if @started
      @persistence.allow_concurrent_readers
      @started = true
      @audit_subscriber.start
      @bus.run
      Log.info { "engine started" }
    end

    def drain : Bool
      return false if @bus.closed?

      spawn { @bus.publish(Events::ShutdownRequested.new) rescue nil }
      return true if @audit_subscriber.await_drain(@drain_limit)

      Log.error { "gave up on audit events that could not be written within #{@drain_limit.total_seconds.to_i}s" }
      @bus.stop
      false
    end

    def stop : Bool
      return true unless @started
      Log.info { "engine stopping" }
      drained = drain
      @audit_subscriber.stop
      @bus.stop
      @started = false
      Log.info { "engine stopped" }
      drained && !@audit_subscriber.lost_entries?
    end
  end
end
