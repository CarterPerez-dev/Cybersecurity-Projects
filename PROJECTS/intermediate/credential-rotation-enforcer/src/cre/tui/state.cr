# ===================
# ©AngelaMos | 2026
# state.cr
#
# What the screen shows: active rotations, recent events and a few counts
#
# apply takes in one event. The bus drops events if the screen cannot keep up,
# so nothing here may count on having seen all of them. The progress of a
# rotation, for example, follows from the name of its step.
#
# Key exports:
#   State - apply for events, update_counts and forget for snapshotter.cr
#   RotationRow, EventRow - one line on the screen each
#
# Connects to:
#   tui.cr - applies the events of the bus
#   snapshotter.cr - brings the counts from the database
#   renderer.cr - draws it
# ===================

require "../events/credential_events"
require "../events/system_events"

module CRE::Tui
  class State
    MAX_RECENT_EVENTS    = 20
    MAX_ACTIVE_ROTATIONS = 10

    STEPS = {:generate, :apply, :verify, :commit}

    record EventRow,
      occurred_at : Time,
      label : String,
      summary : String

    record RotationRow,
      credential_id : UUID,
      rotator_kind : String,
      step : String,
      progress : Int32

    @recent : Array(EventRow)
    @active : Hash(UUID, RotationRow)
    @completed_24h : Int32
    @started_at : Time
    @kek_version : Int32
    @creds_total : Int32
    @due_now : Int32
    @overdue : Int32

    def initialize(@kek_version : Int32 = 0)
      @recent = [] of EventRow
      @active = {} of UUID => RotationRow
      @completed_24h = 0
      @creds_total = 0
      @due_now = 0
      @overdue = 0
      @started_at = Time.utc
    end

    def update_counts(creds_total : Int32, due_now : Int32, overdue : Int32, completed_24h : Int32) : Nil
      @creds_total = creds_total
      @due_now = due_now
      @overdue = overdue
      @completed_24h = completed_24h
    end

    def forget(credential_ids : Array(UUID)) : Nil
      credential_ids.each { |id| @active.delete(id) }
    end

    def apply(ev : Events::Event) : Nil
      case ev
      when Events::RotationStarted
        @active[ev.credential_id] = RotationRow.new(
          credential_id: ev.credential_id,
          rotator_kind: ev.rotator_kind,
          step: "starting",
          progress: 0,
        )
      when Events::RotationStepStarted
        advance(ev.credential_id, ev.step, steps_before(ev.step))
      when Events::RotationStepCompleted
        advance(ev.credential_id, ev.step, steps_before(ev.step) + 1)
      when Events::RotationCompleted
        @active.delete(ev.credential_id)
        push_event(ev, "ok", "rotation completed for #{short(ev.credential_id)}")
      when Events::RotationFailed
        @active.delete(ev.credential_id)
        push_event(ev, "fail", "rotation FAILED for #{short(ev.credential_id)}: #{ev.reason}")
      when Events::PolicyViolation
        push_event(ev, "warn", "policy '#{ev.policy_name}' violated by #{short(ev.credential_id)}")
      when Events::AlertRaised
        label = case ev.severity
                in Events::Severity::Critical then "crit"
                in Events::Severity::Warn     then "warn"
                in Events::Severity::Info     then "info"
                end
        push_event(ev, label, ev.message)
      end
    end

    getter recent : Array(EventRow)
    getter active : Hash(UUID, RotationRow)
    getter completed_24h : Int32
    getter started_at : Time
    getter kek_version : Int32
    getter creds_total : Int32
    getter due_now : Int32
    getter overdue : Int32

    def uptime : Time::Span
      Time.utc - @started_at
    end

    private def advance(credential_id : UUID, step : Symbol, progress : Int32) : Nil
      row = @active[credential_id]?
      @active[credential_id] = row.copy_with(step: step.to_s, progress: progress) if row
    end

    private def steps_before(step : Symbol) : Int32
      STEPS.index(step) || 0
    end

    private def push_event(ev : Events::Event, label : String, summary : String) : Nil
      @recent << EventRow.new(occurred_at: ev.occurred_at, label: label, summary: summary)
      @recent.shift if @recent.size > MAX_RECENT_EVENTS
    end

    private def short(uuid : UUID) : String
      uuid.to_s[0, 8]
    end
  end
end
