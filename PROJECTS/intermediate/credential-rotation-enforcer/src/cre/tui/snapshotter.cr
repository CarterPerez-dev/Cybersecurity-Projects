# ===================
# ©AngelaMos | 2026
# snapshotter.cr
# ===================

require "log"
require "./state"
require "../persistence/persistence"
require "../policy/finding"
require "../policy/policy"

module CRE::Tui
  # Snapshotter polls the persistence layer at a low frequency and updates
  # State#creds_total / due_now / overdue / completed_24h. The TUI render
  # path reads the cached snapshot, never the database — so a slow query
  # can't stall frame paint.
  class Snapshotter
    Log = ::Log.for("cre.tui.snapshotter")

    COMPLETED_WINDOW = 24.hours

    @running : Bool

    def initialize(
      @state : State,
      @persistence : Persistence::Persistence,
      @policies : Array(Policy::Policy) = Policy.registry,
      @interval : Time::Span = 5.seconds,
    )
      @running = false
    end

    def start : Nil
      @running = true
      spawn(name: "tui-snapshotter") do
        refresh
        while @running
          sleep @interval
          break unless @running
          refresh
        end
      end
    end

    def stop : Nil
      @running = false
    end

    def refresh : Nil
      now = Time.utc
      credentials = @persistence.credentials.all
      findings = Policy::Finding.all(credentials, @policies, now)
      overdue = findings.count { |finding| finding.policies.any?(&.overdue?(finding.credential, now)) }
      completed = @persistence.rotations.completed_since(now - COMPLETED_WINDOW)
      @state.update_counts(credentials.size, findings.count(&.kind.due_soon?), overdue, completed)
      forget_finished_rotations
    rescue ex
      Log.warn(exception: ex) { "tui snapshot refresh failed" }
    end

    # A rotation whose last event was dropped would stay on the screen for good. What is shown has to
    # be looked at first, because another rotation may start before the database has answered.
    private def forget_finished_rotations : Nil
      shown = @state.active.keys
      running = @persistence.rotations.in_flight.map(&.credential_id)
      @state.forget(shown - running)
    end
  end
end
