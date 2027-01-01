# ===================
# ©AngelaMos | 2026
# audit_subscriber.cr
#
# Writes rotations, violations, alerts and sealed batches to the audit log
#
# It subscribes with Overflow::Wait: rather than lose an event, the whole bus
# stands still until the database has caught up. A write that fails ends the
# process with exit code 2. With CRE_AUDIT_FAILURE_MODE=warn it goes on instead
# and raises one alert per outage. That alert comes from a fiber of its own,
# because the bus may be waiting for the fiber that writes.
#
# Key exports:
#   AuditSubscriber - await_drain waits until ShutdownRequested comes through
#
# Connects to:
#   event_bus.cr - hands over every event
#   audit_log.cr - appends the entries
#   engine.cr - starts it before the bus and waits for await_drain
# ===================

require "../event_bus"
require "../../audit/audit_log"
require "../../events/credential_events"
require "../../events/system_events"
require "../../explain"

module CRE::Engine::Subscribers
  class AuditSubscriber
    @ch : Channel(Events::Event)?
    @running : Bool
    @failing : Bool
    @drain_ready : ::Channel(Nil)

    def initialize(@bus : EventBus, @log : Audit::AuditLog, @actor : String = Events::SYSTEM_ACTOR)
      @running = false
      @failing = false
      @drain_ready = ::Channel(Nil).new(1)
    end

    def start : Nil
      @running = true
      ch = @bus.subscribe(buffer: 256, overflow: EventBus::Overflow::Wait)
      @ch = ch
      spawn(name: "audit-sub") do
        while @running
          begin
            ev = ch.receive
          rescue Channel::ClosedError
            break
          end
          handle(ev)
        end
      end
    end

    def stop : Nil
      @running = false
      @ch.try(&.close)
    end

    def await_drain(timeout_span : Time::Span) : Bool
      select
      when @drain_ready.receive
        true
      when timeout(timeout_span)
        false
      end
    end

    private def handle(ev : Events::Event) : Nil
      case ev
      when Events::ShutdownRequested
        @drain_ready.send(nil) rescue nil
        return
      when Events::RotationCompleted
        @log.append("rotation.completed", ev.actor, ev.credential_id, {
          "rotation_id" => ev.rotation_id.to_s,
        })
      when Events::RotationFailed
        @log.append("rotation.failed", ev.actor, ev.credential_id, {
          "rotation_id" => ev.rotation_id.to_s,
          "reason"      => ev.reason,
        })
      when Events::RotationStepCompleted
        @log.append("rotation.step.completed", ev.actor, ev.credential_id, {
          "rotation_id" => ev.rotation_id.to_s,
          "step"        => ev.step.to_s,
        })
      when Events::RotationStepFailed
        @log.append("rotation.step.failed", ev.actor, ev.credential_id, {
          "rotation_id" => ev.rotation_id.to_s,
          "step"        => ev.step.to_s,
          "error"       => ev.error,
        })
      when Events::PolicyViolation
        @log.append("policy.violation", @actor, ev.credential_id, {
          "policy_name" => ev.policy_name,
          "reason"      => ev.reason,
        })
      when Events::AlertRaised
        @log.append("alert.raised", @actor, nil, {
          "severity" => ev.severity.to_s,
          "message"  => ev.message,
        })
      when Events::AuditBatchSealed
        @log.append("audit.batch.sealed", @actor, nil, {
          "start_seq"           => ev.start_seq.to_s,
          "end_seq"             => ev.end_seq.to_s,
          "signing_key_version" => ev.signing_key_version.to_s,
        })
      else
        return
      end
      @failing = false
    rescue ex
      EventBus::Log.error(exception: ex) { "audit subscriber failed to write" }
      failure = "audit log write failed: #{CRE.explain(ex)} (event=#{ev.class.name})"

      mode = ENV["CRE_AUDIT_FAILURE_MODE"]? || "panic"
      abort "FATAL: #{failure}", 2 if mode == "panic"
      alert_once(failure)
    end

    private def alert_once(message : String) : Nil
      return if @failing
      @failing = true
      spawn { @bus.publish(Events::AlertRaised.new(Events::Severity::Critical, message)) rescue nil }
    end
  end
end
