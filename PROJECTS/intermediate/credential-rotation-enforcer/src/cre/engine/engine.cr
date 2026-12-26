# ===================
# ©AngelaMos | 2026
# engine.cr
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

    def initialize(@persistence : Persistence::Persistence, hmac_key : Bytes, hmac_version : Int32 = 1, ratchet_every : Int32 = 1024, @drain_limit : Time::Span = DRAIN_LIMIT)
      @bus = EventBus.new
      @audit_log = Audit::AuditLog.new(@persistence, hmac_key, hmac_version, ratchet_every)
      @audit_subscriber = Subscribers::AuditSubscriber.new(@bus, @audit_log)
      @started = false
    end

    def start : Nil
      raise "engine already started" if @started
      @started = true
      @persistence.allow_concurrent_readers
      @audit_subscriber.start
      @bus.run
      Log.info { "engine started" }
    end

    # Waits until the audit log holds everything that was published before. After the limit it gives up,
    # returns false and closes the bus: whoever waits for room on it would never get any, and has to
    # come to an end.
    def drain : Bool
      return false if @bus.closed?

      # Published from its own fiber, because a bus that is waiting for the
      # audit log may have no room for one more event.
      spawn { @bus.publish(Events::ShutdownRequested.new) rescue nil }
      return true if @audit_subscriber.await_drain(@drain_limit)

      Log.error { "gave up on audit events that could not be written within #{@drain_limit.total_seconds.to_i}s" }
      @bus.stop
      false
    end

    # False when audit events could not be written and are lost.
    def stop : Bool
      return true unless @started
      Log.info { "engine stopping" }
      drained = drain
      @audit_subscriber.stop
      @bus.stop
      @started = false
      Log.info { "engine stopped" }
      drained
    end
  end
end
