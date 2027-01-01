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
#   One that has closed its channel is not asked again
#   Timers and signals get their turn while a fiber publishes without a pause
#   stop ends every wait for room with an error
#   In Drop mode an event is lost as soon as the buffer is full
#
# Connects to:
#   event_bus.cr - the code under test
#   system_events.cr - has the events that are sent
#   daemon.cr (support) - tells when the bus has handed over every event
# ===================

require "../../spec_helper"
require "../../support/daemon"
require "../../../src/cre/engine/event_bus"
require "../../../src/cre/events/system_events"

private alias EventBus = CRE::Engine::EventBus
private alias Tick = CRE::Events::SchedulerTick

private def waiting_in(channel : ::Channel(CRE::Events::Event)) : Int32
  count = 0
  loop do
    select
    when channel.receive
      count += 1
    else
      return count
    end
  end
end

describe EventBus do
  it "delivers events to subscribers" do
    bus = EventBus.new
    bus.run
    events = bus.subscribe(buffer: 16, overflow: EventBus::Overflow::Block)

    bus.publish(CRE::Events::AlertRaised.new(severity: CRE::Events::Severity::Warn, message: "hi"))

    DaemonSpec.published(bus, events).map(&.class).should eq [CRE::Events::AlertRaised]
  ensure
    bus.try(&.stop)
  end

  it "fans out to multiple subscribers" do
    bus = EventBus.new
    bus.run
    subscribers = Array.new(2) { bus.subscribe }

    3.times { bus.publish(Tick.new) }

    bus.publish(DaemonSpec::Marker.new)
    subscribers.each { |events| Array.new(4) { events.receive.class }.should eq [Tick, Tick, Tick, DaemonSpec::Marker] }
  ensure
    bus.try(&.stop)
  end

  it "gives a subscriber only the events that it asks for" do
    bus = EventBus.new
    ticks = bus.subscribe(&.is_a?(Tick))
    all = bus.subscribe
    bus.run

    bus.publish(Tick.new)
    bus.publish(CRE::Events::ShutdownRequested.new)

    2.times { all.receive }
    bus.stop
    ticks.receive.should be_a Tick
    ticks.receive?.should be_nil
  end

  it "forgets a subscriber that has closed its channel" do
    bus = EventBus.new
    asked = 0
    gone = bus.subscribe { |_event| asked += 1; true }
    bus.run
    bus.publish(Tick.new)
    DaemonSpec.settle(bus)
    asked_while_open = asked

    gone.close
    3.times { bus.publish(Tick.new) }
    DaemonSpec.settle(bus)

    asked_while_open.should be > 0
    asked.should eq asked_while_open
  ensure
    bus.try(&.stop)
  end

  it "lets timers and signals through while a fiber publishes without a pause" do
    bus = EventBus.new
    bus.run
    timer_fired = false
    spawn { sleep 1.millisecond; timer_fired = true }

    published = 0
    until timer_fired || published == 1_000_000
      bus.publish(Tick.new)
      published += 1
    end

    timer_fired.should be_true
  ensure
    bus.try(&.stop)
  end

  it "ends every wait for room with an error when it is stopped" do
    bus = EventBus.new(inbox_capacity: 1)
    bus.publish(Tick.new)
    outcome = Channel(Exception?).new(1)
    publishing = false
    spawn do
      publishing = true
      bus.publish(Tick.new)
      outcome.send(nil)
    rescue ex
      outcome.send(ex)
    end
    DaemonSpec.wait_until { publishing }

    bus.stop

    outcome.receive.should be_a EventBus::Closed
    expect_raises(EventBus::Closed) { bus.publish(Tick.new) }
  end

  it "keeps as many events for a slow subscriber in Drop mode as its buffer holds, and loses the rest" do
    bus = EventBus.new
    bus.run
    slow = bus.subscribe(buffer: 2, overflow: EventBus::Overflow::Drop, &.is_a?(Tick))

    5.times { bus.publish(Tick.new) }
    DaemonSpec.settle(bus)

    waiting_in(slow).should eq 2
  ensure
    bus.try(&.stop)
  end
end
