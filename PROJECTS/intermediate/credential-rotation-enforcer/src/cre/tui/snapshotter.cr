# ===================
# ©AngelaMos | 2026
# snapshotter.cr
#
# Asks the database for what the events do not tell the screen
#
# Every 5 seconds it counts the credentials, those that are due soon or overdue,
# and the rotations completed in the last 24 hours. It also takes rotations off
# the screen that are not in flight any more, because the bus may have dropped
# their end. For that it has to read the screen before the database. The other
# way round, a rotation that starts in between would vanish.
#
# Connects to:
#   state.cr - takes the counts and forgets rotations
#   finding.cr - says which credentials are due, as for 'cre check'
#   persistence.cr - has the credentials and the rotations
#   watch.cr - runs it beside the TUI
# ===================

require "log"
require "./state"
require "../persistence/persistence"
require "../policy/finding"
require "../policy/policy"

module CRE::Tui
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

    private def forget_finished_rotations : Nil
      shown = @state.active.keys
      running = @persistence.rotations.in_flight.map(&.credential_id)
      @state.forget(shown - running)
    end
  end
end
