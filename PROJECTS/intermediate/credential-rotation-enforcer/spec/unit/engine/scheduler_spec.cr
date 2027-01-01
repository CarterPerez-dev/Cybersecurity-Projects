# ===================
# ©AngelaMos | 2026
# scheduler_spec.cr
#
# Tests for the ticks of the scheduler
#
# Tests:
#   The first tick comes at once, and others follow at the interval
#   After stop its fiber ends without another tick
#
# Connects to:
#   scheduler.cr - the code under test
#   event_bus.cr - carries the ticks
#   daemon.cr (support) - waits for them
# ===================

require "../../spec_helper"
require "../../support/daemon"
require "../../../src/cre/engine/scheduler"
require "../../../src/cre/engine/event_bus"

private def with_scheduler(interval : Time::Span, & : CRE::Engine::Scheduler, CRE::Engine::EventBus, ::Channel(CRE::Events::Event) ->) : Nil
  bus = CRE::Engine::EventBus.new
  ticks = bus.subscribe
  bus.run
  scheduler = CRE::Engine::Scheduler.new(bus, interval)
  yield scheduler, bus, ticks
ensure
  scheduler.try(&.stop)
  bus.try(&.stop)
end

private def scheduler_fibers : Array(Fiber)
  fibers = [] of Fiber
  Fiber.unsafe_each { |fiber| fibers << fiber if fiber.name == "scheduler" }
  fibers
end

describe CRE::Engine::Scheduler do
  it "publishes a tick immediately on start" do
    with_scheduler(interval: 1.hour) do |scheduler, _bus, ticks|
      scheduler.start

      DaemonSpec.wait_for(CRE::Events::SchedulerTick, ticks)
    end
  end

  it "waits for its interval between two ticks" do
    interval = 20.milliseconds
    with_scheduler(interval) do |scheduler, _bus, ticks|
      scheduler.start

      times = Array.new(4) { DaemonSpec.wait_for(CRE::Events::SchedulerTick, ticks).occurred_at }

      times.each_cons_pair { |earlier, later| (later - earlier).should be >= interval * 0.9 }
    end
  end

  it "publishes nothing more once it has stopped" do
    with_scheduler(interval: 20.milliseconds) do |scheduler, bus, ticks|
      others = scheduler_fibers
      scheduler.start
      fiber = (scheduler_fibers - others).first
      DaemonSpec.wait_for(CRE::Events::SchedulerTick, ticks)

      scheduler.stop
      DaemonSpec.published(bus, ticks)
      DaemonSpec.wait_until { fiber.dead? }

      DaemonSpec.published(bus, ticks).should be_empty
    end
  end
end
