# ===================
# ©AngelaMos | 2026
# state.cr
# ===================

require "../events/credential_events"
require "../events/system_events"

module CRE::Tui
  # State holds the rolling view of recent events for the TUI to render.
  # Updated synchronously from the event subscriber; rendering reads it.
  #
  # The bus drops events when the terminal is slow, so nothing in here may
  # depend on having seen all of them.
  class State
    MAX_RECENT_EVENTS    = 20
    MAX_ACTIVE_ROTATIONS = 10

    STEPS = {:generate, :apply, :verify, :commit}

    record EventRow,
      occurred_at : Time,
      symbol : String,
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
        push_event("✓", "rotation completed for #{short(ev.credential_id)}")
      when Events::RotationFailed
        @active.delete(ev.credential_id)
        push_event("!", "rotation FAILED for #{short(ev.credential_id)}: #{ev.reason}")
      when Events::PolicyViolation
        push_event("⚠", "policy '#{ev.policy_name}' violated by #{short(ev.credential_id)}")
      when Events::AlertRaised
        sym = case ev.severity
              in Events::Severity::Critical then "!"
              in Events::Severity::Warn     then "⚠"
              in Events::Severity::Info     then "ℹ"
              end
        push_event(sym, ev.message)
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

    private def push_event(symbol : String, summary : String) : Nil
      @recent << EventRow.new(occurred_at: Time.utc, symbol: symbol, summary: summary)
      @recent.shift if @recent.size > MAX_RECENT_EVENTS
    end

    private def short(uuid : UUID) : String
      uuid.to_s[0, 8]
    end
  end
end
