# ===================
# ©AngelaMos | 2026
# version.cr
#
# Prints the version with the name of the program in front
#
# No command uses this: cli.cr answers 'cre version' itself, with the bare
# number.
#
# Connects to:
#   version.cr (src/cre) - has the number
# ===================

require "../../version"

module CRE::Cli::Commands
  module Version
    def self.print(io : IO) : Nil
      io.puts "cre v#{CRE::VERSION}"
    end
  end
end
