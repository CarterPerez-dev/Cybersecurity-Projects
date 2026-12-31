# ===================
# ©AngelaMos | 2026
# demo.cr
#
# 'cre demo', the tour that needs no server and no key
#
# Only warnings are logged, so that no log line breaks into the story.
#
# Connects to:
#   tier_1.cr - tells the story
#   cli.cr - runs it
# ===================

require "log"
require "../../demo/tier_1"

module CRE::Cli::Commands
  class Demo
    def execute(argv : Array(String), io : IO) : Int32
      _help_requested = false
      OptionParser.parse(argv) do |parser|
        parser.banner = "Usage: cre demo (tier-1, no external deps)"
        parser.on("-h", "--help", "show this help") { _help_requested = true; io.puts parser }
      end
      return 0 if _help_requested

      ::Log.setup(:warn)
      CRE::Demo::Tier1.run(io)
    end
  end
end
