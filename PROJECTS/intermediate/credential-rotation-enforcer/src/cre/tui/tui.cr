# ===================
# ©AngelaMos | 2026
# tui.cr
# ===================

require "log"
require "./ansi"
require "./state"
require "./renderer"
require "./snapshotter"
require "../engine/event_bus"

module CRE::Tui
  # Tui glues State + Renderer to the event bus. A single fiber consumes events
  # (Drop overflow - stale UI is acceptable) and triggers a repaint at most
  # every refresh_interval to coalesce bursts.
  class Tui
    Log = ::Log.for("cre.tui")

    @running : Bool
    @failing : Bool
    @ch : ::Channel(Events::Event)?
    @last_render : Time

    def initialize(
      @bus : Engine::EventBus,
      @state : State = State.new,
      @io : IO = STDOUT,
      @refresh_interval : Time::Span = 200.milliseconds,
      @use_color : Bool = true,
    )
      @running = false
      @failing = false
      @last_render = Time::UNIX_EPOCH
    end

    def start : Nil
      @running = true
      ch = @bus.subscribe(buffer: 64, overflow: Engine::EventBus::Overflow::Drop)
      @ch = ch
      enter_alt_screen if @io == STDOUT

      spawn(name: "tui-events") do
        while @running
          begin
            ev = ch.receive
          rescue ::Channel::ClosedError
            break
          end
          surviving_errors do
            @state.apply(ev)
            maybe_render
          end
        end
      end

      spawn(name: "tui-tick") do
        while @running
          sleep @refresh_interval
          surviving_errors { maybe_render } if @running
        end
      end

      surviving_errors { maybe_render(force: true) }
    end

    # Gives the terminal back. Does nothing when that has been done, and never raises, because the
    # daemon still has to be stopped after it.
    def stop : Nil
      return unless @running
      @running = false
      @ch.try(&.close)
      surviving_errors { leave_alt_screen } if @io == STDOUT
    end

    def state : State
      @state
    end

    def force_render : Nil
      Renderer.new(@state, @io, @use_color).render
      @last_render = Time.utc
    end

    # An error would end the fiber it happens in, and the screen would stand still while the daemon
    # goes on. Only the first one is logged, because the next frame most likely meets the same.
    private def surviving_errors(&) : Nil
      yield
    rescue ex
      Log.error(exception: ex) { "cannot update the screen" } unless @failing
      @failing = true
    end

    private def maybe_render(force : Bool = false) : Nil
      now = Time.utc
      return if !force && (now - @last_render) < @refresh_interval
      Renderer.new(@state, @io, @use_color).render
      @last_render = now
      @failing = false
    end

    private def enter_alt_screen : Nil
      @io << Ansi::ENTER_ALT_SCREEN
      @io << Ansi::HIDE_CURSOR
      @io << Ansi::CLEAR_SCREEN
      @io.flush
    end

    private def leave_alt_screen : Nil
      @io << Ansi::SHOW_CURSOR
      @io << Ansi::LEAVE_ALT_SCREEN
      @io.flush
    end
  end
end
