# ===================
# ©AngelaMos | 2026
# ansi.cr
#
# Escape sequences for colors, the cursor and the screen
#
# cre uses no library for its screen, so they are written out here. strip takes
# them out of a text again, to measure it or to compare it.
#
# Connects to:
#   renderer.cr, tui.cr - draw the screen with them
#   tier_1.cr - colors the output of 'cre demo'
# ===================

module CRE::Tui
  module Ansi
    ESC = "\e["

    CLEAR_SCREEN = "#{ESC}2J"
    CLEAR_LINE   = "#{ESC}2K"
    CLEAR_BELOW  = "#{ESC}J"
    HIDE_CURSOR  = "#{ESC}?25l"
    SHOW_CURSOR  = "#{ESC}?25h"
    HOME         = "#{ESC}H"
    RESET        = "#{ESC}0m"

    ENTER_ALT_SCREEN = "#{ESC}?1049h"
    LEAVE_ALT_SCREEN = "#{ESC}?1049l"

    BOLD = "#{ESC}1m"
    DIM  = "#{ESC}2m"

    FG_RED    = "#{ESC}31m"
    FG_GREEN  = "#{ESC}32m"
    FG_YELLOW = "#{ESC}33m"
    FG_BLUE   = "#{ESC}34m"
    FG_CYAN   = "#{ESC}36m"
    FG_WHITE  = "#{ESC}37m"
    FG_GRAY   = "#{ESC}90m"

    def self.move(row : Int, col : Int) : String
      "#{ESC}#{row};#{col}H"
    end

    def self.colorize(text : String, color : String) : String
      "#{color}#{text}#{RESET}"
    end

    def self.green(text : String) : String
      colorize(text, FG_GREEN)
    end

    def self.red(text : String) : String
      colorize(text, FG_RED)
    end

    def self.yellow(text : String) : String
      colorize(text, FG_YELLOW)
    end

    def self.cyan(text : String) : String
      colorize(text, FG_CYAN)
    end

    def self.gray(text : String) : String
      colorize(text, FG_GRAY)
    end

    def self.bold(text : String) : String
      colorize(text, BOLD)
    end

    def self.dim(text : String) : String
      colorize(text, DIM)
    end

    def self.strip(text : String) : String
      text.gsub(/\e\[[0-9;?]*[a-zA-Z]/, "")
    end
  end
end
