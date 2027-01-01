# ===================
# ©AngelaMos | 2026
# renderer.cr
#
# Draws one frame of the screen
#
# A frame starts in the top left corner and covers the one before. What a taller
# one has left below is cleared. It goes to any IO, so a spec can read it as
# text. Escape sequences take no room on the screen, so pad measures a text
# without them. The text of an event may quote the answer of a server, so it
# goes through one_line, or it could break the frame and color the terminal.
#
# Key exports:
#   Renderer - render writes the counts, the rotations and the last 8 events
#
# Connects to:
#   state.cr - what there is to draw
#   ansi.cr - the colors, and where a frame starts
#   explain.cr - one_line keeps a text inside its line
#   tui.cr - decides when a frame is drawn
# ===================

require "./ansi"
require "./state"
require "../explain"

module CRE::Tui
  class Renderer
    HEADER      = "Credential Rotation Enforcer"
    PANEL_HR    = "─"
    PANEL_BL    = "└"
    PANEL_BR    = "┘"
    PANEL_TL    = "┌"
    PANEL_TR    = "┐"
    PANEL_VL    = "│"
    PANEL_LMID  = "├"
    PANEL_RMID  = "┤"
    WIDTH       = 64
    LABEL_WIDTH =  4

    def initialize(@state : State, @io : IO = STDOUT, @use_color : Bool = true)
    end

    def render : Nil
      @io << Ansi::HOME
      render_header
      render_status
      render_active
      render_recent
      render_footer
      @io << Ansi::CLEAR_BELOW
      @io.flush
    end

    private def render_header : Nil
      title = "#{HEADER} - PID #{Process.pid} | Uptime #{format_span(@state.uptime)}"
      line = pad_centered(title, WIDTH - 2)
      @io << PANEL_TL << PANEL_HR * (WIDTH - 2) << PANEL_TR << '\n'
      @io << PANEL_VL << colorize(line, Ansi::FG_CYAN) << PANEL_VL << '\n'
      @io << PANEL_LMID << PANEL_HR * (WIDTH - 2) << PANEL_RMID << '\n'
    end

    private def render_status : Nil
      header = " STATUS    CREDS    DUE-NOW    OVERDUE    ROTATED-24h    KEK"
      values = " #{colorize("live", Ansi::FG_GREEN)}      #{cell(@state.creds_total, 9)}#{cell(@state.due_now, 11)}#{cell(@state.overdue, 11)}#{cell(@state.completed_24h, 15)}v#{@state.kek_version}"
      @io << PANEL_VL << pad(header, WIDTH - 2) << PANEL_VL << '\n'
      @io << PANEL_VL << pad(values, WIDTH - 2) << PANEL_VL << '\n'
      render_divider(" Active Rotations ")
    end

    private def render_divider(title : String) : Nil
      @io << PANEL_LMID << title << PANEL_HR * (WIDTH - 2 - title.size) << PANEL_RMID << '\n'
    end

    private def cell(n : Int, width : Int) : String
      n.to_s.ljust(width)
    end

    private def render_active : Nil
      if @state.active.empty?
        @io << PANEL_VL << pad("  (no active rotations)", WIDTH - 2) << PANEL_VL << '\n'
      else
        steps = State::STEPS.size
        @state.active.values.first(State::MAX_ACTIVE_ROTATIONS).each do |row|
          progress = "#" * row.progress + "." * (steps - row.progress)
          line = "  #{row.rotator_kind.ljust(20)} [#{progress}]  step #{row.progress}/#{steps}: #{row.step}"
          @io << PANEL_VL << pad(line, WIDTH - 2) << PANEL_VL << '\n'
        end
      end
      render_divider(" Recent Events ")
    end

    private def render_recent : Nil
      if @state.recent.empty?
        @io << PANEL_VL << pad("  (no events yet)", WIDTH - 2) << PANEL_VL << '\n'
      else
        @state.recent.last(8).each do |row|
          ts = row.occurred_at.to_s("%H:%M:%S")
          line = "  #{ts}  #{row.label.ljust(LABEL_WIDTH)}  #{CRE.one_line(row.summary)}"
          @io << PANEL_VL << pad(line, WIDTH - 2) << PANEL_VL << '\n'
        end
      end
    end

    private def render_footer : Nil
      @io << PANEL_BL << PANEL_HR * (WIDTH - 2) << PANEL_BR << '\n'
      @io << colorize(" Press Ctrl+C to exit", Ansi::DIM) << '\n'
    end

    private def colorize(text : String, color : String) : String
      @use_color ? Ansi.colorize(text, color) : text
    end

    private def pad(text : String, width : Int) : String
      visible = Ansi.strip(text)
      return text[0, width + (text.size - visible.size)] if visible.size >= width
      text + " " * (width - visible.size)
    end

    private def pad_centered(text : String, width : Int) : String
      visible_size = Ansi.strip(text).size
      return text[0, width] if visible_size >= width
      pad = (width - visible_size) // 2
      " " * pad + text + " " * (width - pad - visible_size)
    end

    private def format_span(span : Time::Span) : String
      total = span.total_seconds.to_i
      hours = total // 3600
      mins = (total % 3600) // 60
      "#{hours}h #{mins}m"
    end
  end
end
