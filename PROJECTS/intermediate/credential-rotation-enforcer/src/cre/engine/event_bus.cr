# ===================
# ©AngelaMos | 2026
# event_bus.cr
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

    # The block says which events the subscriber gets. One that handles only some of them should ask
    # for those, or the rest fills its buffer.
    def subscribe(buffer : Int32 = 64, overflow : Overflow = Overflow::Block, &wants : Events::Event -> Bool) : Channel(Events::Event)
      ch = Channel(Events::Event).new(capacity: buffer)
      @subs_mutex.synchronize { @subs << Subscription.new(ch, overflow, wants) }
      ch
    end

    # Gives way after every event. Reading a file or SQLite never does, so a fiber that rotates one
    # credential after the other would keep every signal and every timer waiting until it is done.
    #
    # Raises Closed once the bus has been stopped, also in a fiber that was waiting for room on it.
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
          @subs_mutex.synchronize { @subs.dup }.each { |s| dispatch(s, ev) }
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

    # Dispatch isolates each subscriber so a slow one cannot block the bus
    # for everyone else (head-of-line blocking).
    #
    # Drop overflow uses a non-blocking select+default; rejections are
    # logged. Block overflow uses a select with a timeout; if the
    # subscriber's buffer stays full beyond the timeout, the event is
    # logged as dropped and the bus moves on rather than freezing the
    # entire pipeline.
    #
    # Wait overflow is the exception, for the audit log: it never drops, so
    # everything stands still until the subscriber has room again.
    #
    # A subscriber with Wait or Block must not publish from the fiber that
    # empties its channel. As soon as both buffers are full, it would wait
    # for the bus while the bus waits for it.
    private def dispatch(sub : Subscription, ev : Events::Event) : Nil
      return unless sub.wants.call(ev)

      case sub.overflow
      in Overflow::Wait
        sub.channel.send(ev)
      in Overflow::Block
        select
        when sub.channel.send(ev)
          # delivered
        when timeout(@block_send_timeout)
          Log.warn { "subscriber stalled past #{@block_send_timeout.total_seconds}s; dropped: #{ev.class.name}" }
        end
      in Overflow::Drop
        select
        when sub.channel.send(ev)
          # delivered
        else
          Log.warn { "subscriber drop: #{ev.class.name}" }
        end
      end
    rescue Channel::ClosedError
      # subscriber gone; remove from list lazily on next dispatch
    end
  end
end
