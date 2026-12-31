# ===================
# ©AngelaMos | 2026
# event_bus_spec.cr
#
# Tests for how events get from publish to the subscribers
#
# audit_subscriber_spec.cr covers the Wait mode, which only the audit subscriber
# uses.
#
# Tests:
#   Every subscriber gets an event, or only those that its block asks for
#   Timers and signals get their turn while a fiber publishes without a pause
#   stop ends every wait for room with an error
#   A slow subscriber in Drop mode loses events
#
# Connects to:
#   event_bus.cr - the code under test
#   system_events.cr - has the events that are sent
# ===================

require "../../spec_helper"
require "../../../src/cre/engine/event_bus"
require "../../../src/cre/events/system_events"

describe CRE::Engine::EventBus do
  it "delivers events to subscribers" do
    bus = CRE::Engine::EventBus.new
    bus.run
    received = [] of String
    received_mutex = Mutex.new
    ch = bus.subscribe(buffer: 16, overflow: CRE::Engine::EventBus::Overflow::Block)
    spawn do
      loop do
        ev = ch.receive
        received_mutex.synchronize { received << ev.class.name }
      rescue Channel::ClosedError
        break
      end
    end

    bus.publish(CRE::Events::AlertRaised.new(severity: CRE::Events::Severity::Warn, message: "hi"))
    sleep 0.1.seconds

    received_mutex.synchronize { received.should contain("CRE::Events::AlertRaised") }
  ensure
    bus.try(&.stop)
  end

  it "fans out to multiple subscribers" do
    bus = CRE::Engine::EventBus.new
    bus.run

    counter1 = Atomic(Int32).new(0)
    counter2 = Atomic(Int32).new(0)
    ch1 = bus.subscribe
    ch2 = bus.subscribe
    spawn do
      loop do
        ch1.receive
        counter1.add(1)
      rescue Channel::ClosedError
        break
      end
    end
    spawn do
      loop do
        ch2.receive
        counter2.add(1)
      rescue Channel::ClosedError
        break
      end
    end

    3.times { bus.publish(CRE::Events::SchedulerTick.new) }
    sleep 0.1.seconds

    counter1.get.should eq 3
    counter2.get.should eq 3
  ensure
    bus.try(&.stop)
  end

  it "gives a subscriber only the events that it asks for" do
    bus = CRE::Engine::EventBus.new
    ticks = bus.subscribe(&.is_a?(CRE::Events::SchedulerTick))
    all = bus.subscribe
    bus.run

    bus.publish(CRE::Events::SchedulerTick.new)
    bus.publish(CRE::Events::ShutdownRequested.new)

    2.times { all.receive }
    bus.stop
    ticks.receive.should be_a CRE::Events::SchedulerTick
    ticks.receive?.should be_nil
  end

  it "lets timers and signals through while a fiber publishes without a pause" do
    bus = CRE::Engine::EventBus.new
    bus.run
    timer_fired = false
    spawn { sleep 1.millisecond; timer_fired = true }

    published = 0
    until timer_fired || published == 1_000_000
      bus.publish(CRE::Events::SchedulerTick.new)
      published += 1
    end

    timer_fired.should be_true
  ensure
    bus.try(&.stop)
  end

  it "ends every wait for room with an error when it is stopped" do
    bus = CRE::Engine::EventBus.new(inbox_capacity: 1)
    bus.publish(CRE::Events::SchedulerTick.new)
    outcome = Channel(Exception?).new(1)
    spawn do
      bus.publish(CRE::Events::SchedulerTick.new)
      outcome.send(nil)
    rescue ex
      outcome.send(ex)
    end
    Fiber.yield

    bus.stop

    outcome.receive.should be_a CRE::Engine::EventBus::Closed
    expect_raises(CRE::Engine::EventBus::Closed) { bus.publish(CRE::Events::SchedulerTick.new) }
  end

  it "drops on Drop overflow when subscriber is slow" do
    bus = CRE::Engine::EventBus.new
    bus.run
    ch = bus.subscribe(buffer: 1, overflow: CRE::Engine::EventBus::Overflow::Drop)
    5.times { bus.publish(CRE::Events::SchedulerTick.new) }
    sleep 0.1.seconds
    delivered = 0
    drained = false
    until drained
      select
      when ch.receive
        delivered += 1
      else
        drained = true
      end
    end
    delivered.should be <= 5
    delivered.should be < 5
  ensure
    bus.try(&.stop)
  end
end
