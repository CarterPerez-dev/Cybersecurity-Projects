# ===================
# ©AngelaMos | 2026
# audit_subscriber.cr
#
# Writes rotations, violations, alerts and sealed batches to the audit log
#
# It subscribes with Overflow::Wait: rather than lose an event, the whole bus
# stands still until the database has caught up. An entry gets the time of its
# event, not the one of the write. cre can be killed after a rotation has ended
# and before the entry about that is written. So a rotation is marked once the
# log has its end. One that ended 15 minutes ago and has no mark gets its entry
# at the next start or tick. A younger one may belong to a process that is just
# about to write. If it ended as Inconsistent, the log first gets the alert,
# because nobody looks at a rotation with a mark again. That alert is on the bus
# only for the notifiers. A write that fails ends the process with exit code 2.
# With FailureMode::Warn it goes on instead and raises one alert per outage.
# Alerts come from a fiber of their own, because the bus may be waiting for the
# fiber that writes. lost_entries? remembers the failure, even if the log works
# again later, because the gap stays.
#
# Key exports:
#   AuditSubscriber - await_drain waits until ShutdownRequested comes through
#   AuditSubscriber#lost_entries? - whether an event is missing in the log
#   AuditSubscriber::FailureMode - what CRE_AUDIT_FAILURE_MODE can name
#
# Connects to:
#   event_bus.cr - hands over every event
#   audit_log.cr - appends the entries
#   repos.cr - RotationsRepo knows the rotations without a mark
#   rotator.cr - has TIME_LIMIT, the 15 minutes
#   engine.cr - starts it before the bus and waits for await_drain
#   bootstrap.cr - reads the failure mode when cre starts
# ===================

require "../event_bus"
require "../../audit/audit_log"
require "../../events/credential_events"
require "../../events/system_events"
require "../../explain"
require "../../persistence/repos"
require "../../rotators/rotator"

module CRE::Engine::Subscribers
  class AuditSubscriber
    enum FailureMode
      Panic
      Warn
    end

    getter? lost_entries = false

    @ch : Channel(Events::Event)?
    @running : Bool
    @failing : Bool
    @drain_ready : ::Channel(Nil)

    def initialize(@bus : EventBus, @log : Audit::AuditLog, @rotations : Persistence::RotationsRepo, @failure_mode : FailureMode = FailureMode::Panic)
      @running = false
      @failing = false
      @drain_ready = ::Channel(Nil).new(1)
    end

    def start : Nil
      @running = true
      ch = @bus.subscribe(buffer: 256, overflow: EventBus::Overflow::Wait)
      @ch = ch
      spawn(name: "audit-sub") do
        record_missing_ends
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
      when Events::SchedulerTick
        record_missing_ends
      else
        record(ev)
      end
    end

    private def record(ev : Events::Event) : Bool
      case ev
      when Events::RotationCompleted
        @log.append("rotation.completed", ev.actor, ev.credential_id, {
          "rotation_id" => ev.rotation_id.to_s,
        }, ev.occurred_at)
        @rotations.mark_recorded(ev.rotation_id)
      when Events::RotationFailed
        @log.append("rotation.failed", ev.actor, ev.credential_id, {
          "rotation_id" => ev.rotation_id.to_s,
          "reason"      => ev.reason,
        }, ev.occurred_at)
        @rotations.mark_recorded(ev.rotation_id)
      when Events::RotationStepCompleted
        @log.append("rotation.step.completed", ev.actor, ev.credential_id, {
          "rotation_id" => ev.rotation_id.to_s,
          "step"        => ev.step.to_s,
        }, ev.occurred_at)
      when Events::RotationStepFailed
        @log.append("rotation.step.failed", ev.actor, ev.credential_id, {
          "rotation_id" => ev.rotation_id.to_s,
          "step"        => ev.step.to_s,
          "error"       => ev.error,
        }, ev.occurred_at)
      when Events::PolicyViolation
        @log.append("policy.violation", Events::SYSTEM_ACTOR, ev.credential_id, {
          "policy_name" => ev.policy_name,
          "reason"      => ev.reason,
        }, ev.occurred_at)
      when Events::AlertRaised
        return true if ev.recorded?
        @log.append("alert.raised", Events::SYSTEM_ACTOR, nil, {
          "severity" => ev.severity.to_s,
          "message"  => ev.message,
        }, ev.occurred_at)
      when Events::AuditBatchSealed
        @log.append("audit.batch.sealed", Events::SYSTEM_ACTOR, nil, {
          "start_seq"           => ev.start_seq.to_s,
          "end_seq"             => ev.end_seq.to_s,
          "signing_key_version" => ev.signing_key_version.to_s,
        }, ev.occurred_at)
      else
        return true
      end
      @failing = false
      true
    rescue ex
      EventBus::Log.error(exception: ex) { "audit subscriber failed to write" }
      failure = "audit log write failed: #{CRE.explain(ex)} (event=#{ev.class.name})"
      abort "FATAL: #{failure}", 2 if @failure_mode.panic?
      @lost_entries = true
      publish(Events::AlertRaised.new(Events::Severity::Critical, failure)) unless @failing
      @failing = true
      false
    end

    private def record_missing_ends : Nil
      @rotations.unrecorded.each do |rotation|
        ended_at = rotation.completed_at || rotation.started_at
        next if Time.utc < ended_at + Rotators::Rotator::TIME_LIMIT
        break if rotation.state.inconsistent? && !raise_missing_alert(rotation)
        break unless record(end_of(rotation, ended_at))
      end
    rescue ex
      EventBus::Log.error(exception: ex) { "cannot look for rotations whose end is missing in the audit log; the next tick tries again" }
    end

    private def raise_missing_alert(rotation : Persistence::RotationRecord) : Bool
      message = "rotation #{rotation.id} for credential #{rotation.credential_id} ended as Inconsistent: #{rotation.failure_reason}"
      return false unless record(Events::AlertRaised.new(Events::Severity::Critical, message, rotation.channels))
      publish(Events::AlertRaised.new(Events::Severity::Critical, message, rotation.channels, recorded: true))
      true
    end

    private def end_of(rotation : Persistence::RotationRecord, ended_at : Time) : Events::RotationEvent
      return Events::RotationCompleted.new(rotation.credential_id, rotation.id, occurred_at: ended_at) if rotation.state.completed?
      Events::RotationFailed.new(rotation.credential_id, rotation.id, rotation.failure_reason.to_s, occurred_at: ended_at)
    end

    private def publish(alert : Events::AlertRaised) : Nil
      spawn { @bus.publish(alert) rescue nil }
    end
  end
end
