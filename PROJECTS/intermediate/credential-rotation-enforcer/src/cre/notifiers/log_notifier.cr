# ===================
# ©AngelaMos | 2026
# log_notifier.cr
#
# Writes rotations, violations and alerts to the structured log
#
# Of a rotation it logs only how it ended, with the ids as fields. A policy can
# keep its events out of here with notify_via. If this cannot keep up, the bus
# drops events, so only the audit log is a complete record.
#
# Connects to:
#   event_bus.cr - hands over the events
#   credential_events.cr, system_events.cr - define the events
#   daemon.cr - starts it for 'cre run' and 'cre watch'
# ===================

require "log"
require "../engine/event_bus"
require "../events/credential_events"
require "../events/system_events"

module CRE::Notifiers
  class LogNotifier
    Log = ::Log.for("cre.notifier")

    @ch : ::Channel(Events::Event)?
    @running : Bool

    def initialize(@bus : Engine::EventBus)
      @running = false
    end

    def start : Nil
      @running = true
      ch = @bus.subscribe(buffer: 64, overflow: Engine::EventBus::Overflow::Drop)
      @ch = ch
      spawn(name: "log-notifier") do
        while @running
          begin
            ev = ch.receive
          rescue ::Channel::ClosedError
            break
          end
          emit(ev)
        end
      end
    end

    def stop : Nil
      @running = false
      @ch.try(&.close)
    end

    private def emit(ev : Events::Event) : Nil
      return unless ev.notifies?(Policy::Channel::StructuredLog)

      case ev
      when Events::RotationCompleted
        Log.info &.emit("rotation completed", credential_id: ev.credential_id.to_s, rotation_id: ev.rotation_id.to_s)
      when Events::RotationFailed
        Log.error &.emit("rotation failed", credential_id: ev.credential_id.to_s, rotation_id: ev.rotation_id.to_s, reason: ev.reason)
      when Events::PolicyViolation
        Log.warn &.emit("policy violation", credential_id: ev.credential_id.to_s, policy: ev.policy_name, reason: ev.reason)
      when Events::AlertRaised
        case ev.severity
        in Events::Severity::Critical then Log.error &.emit("alert", text: ev.message)
        in Events::Severity::Warn     then Log.warn &.emit("alert", text: ev.message)
        in Events::Severity::Info     then Log.info &.emit("alert", text: ev.message)
        end
      end
    end
  end
end
