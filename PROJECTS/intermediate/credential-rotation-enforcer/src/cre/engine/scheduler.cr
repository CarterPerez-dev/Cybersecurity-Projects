# ===================
# ©AngelaMos | 2026
# scheduler.cr
#
# Publishes a SchedulerTick at a fixed interval, every minute by default
#
# The first tick comes at once, so that no policy waits a whole interval after a
# start. stop only sets a flag, and the fiber ends when it wakes up.
#
# Connects to:
#   event_bus.cr - carries the ticks
#   evaluator.cr - evaluates all policies on each tick
#   rotation_worker.cr - closes the rotations that were cut off on each tick
#   daemon.cr - starts it last, so that every subscriber gets the first tick
# ===================

require "log"
require "./event_bus"
require "../events/system_events"

module CRE::Engine
  class Scheduler
    Log = ::Log.for("cre.scheduler")

    @running : Bool

    def initialize(@bus : EventBus, @interval : Time::Span = 60.seconds)
      @running = false
    end

    def start : Nil
      @running = true
      spawn(name: "scheduler") do
        @bus.publish Events::SchedulerTick.new
        while @running
          sleep @interval
          break unless @running
          begin
            @bus.publish Events::SchedulerTick.new
          rescue ex
            Log.error(exception: ex) { "scheduler tick publish failed" }
          end
        end
      end
    end

    def stop : Nil
      @running = false
    end
  end
end
