# ===================
# ©AngelaMos | 2026
# tui_demo.cr
#
# Plays made-up events on the screen of 'cre watch'
#
# This shows the TUI without a daemon, a database or a key: three rotations,
# one of which fails, and a few alerts in between. The script takes seven
# seconds. A signal or a short --seconds closes the bus while it is running, so
# the error that publish raises then is swallowed.
#
# Connects to:
#   tui_demo.cr (commands) - runs it for 'cre tui-demo'
#   tui.cr, event_bus.cr - the real screen and the real bus
#   stop_signal.cr - waits for a signal or for the end of the time
# ===================

require "../cli/stop_signal"
require "../engine/event_bus"
require "../tui/tui"
require "../events/credential_events"
require "../events/system_events"

module CRE::Demo
  module TuiDemo
    def self.run(io : IO = STDOUT, seconds : Int32 = 8) : Int32
      bus = CRE::Engine::EventBus.new
      tui = CRE::Tui::Tui.new(bus, io: io, refresh_interval: 150.milliseconds)
      stop_signal = CRE::Cli::StopSignal.new
      show_counts(tui.state, overdue: 1, completed: 7)
      bus.run
      tui.start

      spawn do
        run_script(bus, tui.state)
      end

      stop_signal.wait(seconds.seconds + 0.5.seconds)
      tui.stop
      bus.stop
      0
    end

    private def self.show_counts(state : CRE::Tui::State, overdue : Int32, completed : Int32) : Nil
      state.update_counts(creds_total: 42, due_now: 5, overdue: overdue, completed_24h: completed)
    end

    private def self.run_script(bus : CRE::Engine::EventBus, state : CRE::Tui::State) : Nil
      cred_a = UUID.random
      cred_c = UUID.random
      cred_d = UUID.random

      sleep 0.5.seconds
      bus.publish CRE::Events::PolicyViolation.new(cred_a, "production-databases", "credential exceeded max_age=30.days (last rotated 47 days ago)")

      sleep 0.5.seconds
      rot_a = UUID.random
      bus.publish CRE::Events::RotationStarted.new(cred_a, rot_a, "aws_secretsmgr")
      bus.publish CRE::Events::RotationStepStarted.new(cred_a, rot_a, :generate)

      sleep 0.5.seconds
      bus.publish CRE::Events::AlertRaised.new(CRE::Events::Severity::Warn, "credential 'billing-api' is due in 3 days")

      sleep 0.5.seconds
      bus.publish CRE::Events::RotationStepCompleted.new(cred_a, rot_a, :generate)
      bus.publish CRE::Events::RotationStepStarted.new(cred_a, rot_a, :apply)

      sleep 0.5.seconds
      bus.publish CRE::Events::RotationStepCompleted.new(cred_a, rot_a, :apply)
      bus.publish CRE::Events::RotationStepStarted.new(cred_a, rot_a, :verify)

      sleep 0.5.seconds
      rot_c = UUID.random
      bus.publish CRE::Events::RotationStarted.new(cred_c, rot_c, "github_pat")
      bus.publish CRE::Events::RotationStepStarted.new(cred_c, rot_c, :generate)

      sleep 0.5.seconds
      bus.publish CRE::Events::RotationStepCompleted.new(cred_a, rot_a, :verify)
      bus.publish CRE::Events::RotationStepStarted.new(cred_a, rot_a, :commit)

      sleep 0.5.seconds
      bus.publish CRE::Events::RotationStepCompleted.new(cred_a, rot_a, :commit)
      bus.publish CRE::Events::RotationCompleted.new(cred_a, rot_a)
      show_counts(state, overdue: 0, completed: 8)

      sleep 0.5.seconds
      bus.publish CRE::Events::AlertRaised.new(CRE::Events::Severity::Warn, "5 credentials approaching expiry within 7 days")
      rot_d = UUID.random
      bus.publish CRE::Events::RotationStarted.new(cred_d, rot_d, "vault_dynamic")
      bus.publish CRE::Events::RotationStepStarted.new(cred_d, rot_d, :generate)

      sleep 0.5.seconds
      bus.publish CRE::Events::RotationStepCompleted.new(cred_c, rot_c, :generate)
      bus.publish CRE::Events::RotationStepStarted.new(cred_c, rot_c, :apply)

      sleep 0.5.seconds
      bus.publish CRE::Events::RotationStepFailed.new(cred_c, rot_c, :apply, "GitHub API 403 - PAT lacks admin:org scope")
      bus.publish CRE::Events::RotationFailed.new(cred_c, rot_c, "GitHub API 403 - PAT lacks admin:org scope")

      sleep 0.5.seconds
      bus.publish CRE::Events::RotationStepCompleted.new(cred_d, rot_d, :generate)
      bus.publish CRE::Events::RotationStepStarted.new(cred_d, rot_d, :apply)
      bus.publish CRE::Events::RotationStepCompleted.new(cred_d, rot_d, :apply)
      bus.publish CRE::Events::RotationStepStarted.new(cred_d, rot_d, :verify)

      sleep 0.5.seconds
      bus.publish CRE::Events::AlertRaised.new(CRE::Events::Severity::Critical, "1 critical: rotation_failure github_pat/deploy-bot needs manual intervention")

      sleep 0.5.seconds
      bus.publish CRE::Events::RotationStepCompleted.new(cred_d, rot_d, :verify)
      bus.publish CRE::Events::RotationStepStarted.new(cred_d, rot_d, :commit)
      bus.publish CRE::Events::RotationStepCompleted.new(cred_d, rot_d, :commit)
      bus.publish CRE::Events::RotationCompleted.new(cred_d, rot_d)
      show_counts(state, overdue: 0, completed: 9)
    rescue
    end
  end
end
