# ===================
# ©AngelaMos | 2026
# system_events.cr
#
# Events of cre itself: alerts, ticks, sealed batches and the shutdown
#
# ShutdownRequested stops nothing. Engine#drain publishes it behind everything
# else, and once the audit subscriber receives it, all earlier events have been
# written to the audit log. An alert is recorded already if the audit subscriber
# raises it itself, about something that a crash has kept out of the log.
#
# Key exports:
#   AlertRaised, Severity - something that an operator should know
#   SchedulerTick - time to look at all credentials and all open rotations
#   AuditBatchSealed - a new signed batch, which is recorded as well
#
# Connects to:
#   scheduler.cr, engine.cr, batch_sealer_scheduler.cr - publish one each
#   evaluator.cr, rotation_orchestrator.cr - raise most of the alerts
#   audit_subscriber.cr - records alerts and batches
# ===================

require "./event"

module CRE::Events
  enum Severity
    Info
    Warn
    Critical
  end

  class AlertRaised < Event
    getter severity : Severity
    getter message : String
    getter? recorded : Bool

    def initialize(@severity : Severity, @message : String, @channels : Array(Policy::Channel) = [] of Policy::Channel, @recorded : Bool = false)
      super()
    end
  end

  class SchedulerTick < Event
  end

  class ShutdownRequested < Event
  end

  class AuditBatchSealed < Event
    getter start_seq : Int64
    getter end_seq : Int64
    getter signing_key_version : Int32

    def initialize(@start_seq : Int64, @end_seq : Int64, @signing_key_version : Int32)
      super()
    end
  end
end
