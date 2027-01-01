# ===================
# ©AngelaMos | 2026
# tui_spec.cr
#
# Test that the screen survives an error
#
# Terminal is a terminal in memory that can refuse to be written to.
#
# Tests:
#   After the error it goes on, with events and without any
#   The error is logged once, although every frame runs into it
#
# Connects to:
#   tui.cr - the code under test
#   event_bus.cr - brings the events
#   daemon.cr (support) - wait_until waits for a frame
# ===================

require "log/spec"
require "../../spec_helper"
require "../../support/daemon"
require "../../../src/cre/tui/tui"

private class Terminal < IO::Memory
  property? out_of_reach = false
  getter refused = 0

  def write(slice : Bytes) : Nil
    return super unless out_of_reach?
    @refused += 1
    raise IO::Error.new("out of reach")
  end

  def frames : Int32
    to_s.scan(CRE::Tui::Ansi::HOME).size
  end
end

private def with_tui(terminal : Terminal, & : CRE::Engine::EventBus ->) : Nil
  bus = CRE::Engine::EventBus.new
  tui = CRE::Tui::Tui.new(bus, io: terminal, refresh_interval: 5.milliseconds)
  bus.run
  tui.start
  yield bus
ensure
  tui.try(&.stop)
  bus.try(&.stop)
end

describe CRE::Tui::Tui do
  it "goes on after an error, with events and without, and logs it once" do
    terminal = Terminal.new
    logged = Log.capture("cre.tui") do
      with_tui(terminal) do |bus|
        terminal.out_of_reach = true
        DaemonSpec.wait_until do
          bus.publish CRE::Events::SchedulerTick.new
          terminal.refused > 10
        end
        terminal.out_of_reach = false

        bus.publish CRE::Events::AlertRaised.new(CRE::Events::Severity::Info, "back again")
        DaemonSpec.wait_until { terminal.to_s.includes?("back again") }
        frames = terminal.frames
        DaemonSpec.wait_until { terminal.frames > frames + 2 }
      end
    end
    logged.check(:error, "cannot update the screen")
    logged.empty
  end
end
