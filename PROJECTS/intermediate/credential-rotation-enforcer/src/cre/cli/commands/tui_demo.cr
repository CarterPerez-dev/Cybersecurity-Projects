# ===================
# ©AngelaMos | 2026
# tui_demo.cr
#
# 'cre tui-demo', which shows the screen of 'cre watch' with made-up events
#
# Connects to:
#   tui_demo.cr (demo) - plays the events for as long as --seconds says
#   cli.cr - runs it
# ===================

require "../arguments"
require "../../demo/tui_demo"

module CRE::Cli::Commands
  class TuiDemo
    DEFAULT_SECONDS = 8

    def execute(argv : Array(String), io : IO) : Int32
      seconds = DEFAULT_SECONDS
      wanted = Arguments.parse(argv, io, "Usage: cre tui-demo [--seconds=N]") do |parser|
        parser.on("--seconds=N", "duration in seconds (default #{DEFAULT_SECONDS})") { |s| seconds = Arguments.whole_number("--seconds", s, from: 0) }
      end
      return 0 unless wanted

      CRE::Demo::TuiDemo.run(io, seconds)
    end
  end
end
