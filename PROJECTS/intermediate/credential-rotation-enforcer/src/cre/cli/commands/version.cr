# ===================
# ©AngelaMos | 2026
# version.cr
#
# 'cre version', which prints the bare number and nothing else
#
# Connects to:
#   version.cr (src/cre) - has the number
#   cli.cr - runs it
# ===================

require "../arguments"
require "../../version"

module CRE::Cli::Commands
  class Version
    def execute(argv : Array(String), io : IO) : Int32
      return 0 unless Arguments.parse(argv, io, "Usage: cre version")
      io.puts CRE::VERSION
      0
    end
  end
end
