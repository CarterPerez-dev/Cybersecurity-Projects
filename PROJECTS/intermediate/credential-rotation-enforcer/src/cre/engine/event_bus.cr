# ===================
# ©AngelaMos | 2026
# event_bus.cr
#
# Hands every published event to the subscribers that want it
#
# One fiber reads the inbox and sends each event into the channels of the
# subscribers. When such a channel is full, Drop loses the event at once and
# Block after 5 seconds. Wait loses nothing, but the whole bus stands still
# until there is room. A subscriber with Block or Wait must not publish from the
# fiber that empties its channel: once both buffers are full, it waits for the
# bus while the bus waits for it. Whoever wants no more events closes the
# channel, and the bus forgets it with the next event.
#
# Key exports:
#   EventBus - run and stop, publish, and subscribe with a block as a filter
#   EventBus::Overflow - what happens when a subscriber cannot keep up
#   EventBus::Closed - raised by publish once the bus has been stopped
#
# Connects to:
#   event.cr - base class of all events
#   engine.cr - creates the bus and runs it
#   audit_subscriber.cr - the only subscriber with Wait
# ===================

require "log"
require "../events/event"

module CRE::Engine
  class EventBus
    Log = ::Log.for("cre.event_bus")

    class Closed < Exception
      def initialize
        super("cre is stopping and records no more events")
      end
    end

    enum Overflow
      Wait
      Block
      Drop
    end

    record Subscription, channel : Channel(Events::Event), overflow : Overflow, wants : Events::Event -> Bool

    @inbox : Channel(Events::Event)
    @subs : Array(Subscription)
    @subs_mutex : Mutex
    @running : Bool

    def initialize(inbox_capacity : Int32 = 1024, @block_send_timeout : Time::Span = 5.seconds)
      @inbox = Channel(Events::Event).new(capacity: inbox_capacity)
      @subs = [] of Subscription
      @subs_mutex = Mutex.new
      @running = false
    end

    def subscribe(buffer : Int32 = 64, overflow : Overflow = Overflow::Block) : Channel(Events::Event)
      subscribe(buffer, overflow) { true }
    end

    def subscribe(buffer : Int32 = 64, overflow : Overflow = Overflow::Block, &wants : Events::Event -> Bool) : Channel(Events::Event)
      ch = Channel(Events::Event).new(capacity: buffer)
      @subs_mutex.synchronize { @subs << Subscription.new(ch, overflow, wants) }
      ch
    end

    def publish(event : Events::Event) : Nil
      @inbox.send(event)
      Fiber.yield
    rescue Channel::ClosedError
      raise Closed.new
    end

    def run : Nil
      @running = true
      spawn(name: "event-bus") do
        while @running
          begin
            ev = @inbox.receive
          rescue Channel::ClosedError
            break
          end
          subscribers.each { |s| dispatch(s, ev) }
        end
      end
    end

    def stop : Nil
      @running = false
      @inbox.close
      @subs_mutex.synchronize do
        @subs.each(&.channel.close)
      end
    end

    def closed? : Bool
      @inbox.closed?
    end

    private def subscribers : Array(Subscription)
      @subs_mutex.synchronize do
        @subs.reject!(&.channel.closed?)
        @subs.dup
      end
    end

    private def dispatch(sub : Subscription, ev : Events::Event) : Nil
      return unless sub.wants.call(ev)

      case sub.overflow
      in Overflow::Wait
        sub.channel.send(ev)
      in Overflow::Block
        select
        when sub.channel.send(ev)
        when timeout(@block_send_timeout)
          Log.warn { "subscriber stalled past #{@block_send_timeout.total_seconds}s; dropped: #{ev.class.name}" }
        end
      in Overflow::Drop
        select
        when sub.channel.send(ev)
        else
          Log.warn { "subscriber drop: #{ev.class.name}" }
        end
      end
    rescue Channel::ClosedError
    end
  end
end
