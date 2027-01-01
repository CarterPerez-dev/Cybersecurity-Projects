# ===================
# ©AngelaMos | 2026
# output.cr
#
# Output formats of 'cre check' and 'cre policy list'
#
# json prints all rows as one array, ndjson prints one object per line. The
# human text is different in each command, so they write it themselves, in the
# block of print.
#
# Key exports:
#   OutputFormat - Human, Json or Ndjson
#   Output - parse_format reads the value of --output, print writes the rows
#
# Connects to:
#   check.cr, policy.cr (commands) - take --output
#   arguments.cr - has UsageError, for a name that is no format
#   cli.cr - loads this file for them
# ===================

require "json"
require "./arguments"

module CRE::Cli
  enum OutputFormat
    Human
    Json
    Ndjson
  end

  module Output
    def self.parse_format(text : String) : OutputFormat
      OutputFormat.parse?(text) || raise UsageError.new("unknown output format: #{text} (valid: human, json, ndjson)")
    end

    def self.print(io : IO, format : OutputFormat, rows : Array, & : ->) : Nil
      case format
      in OutputFormat::Human  then yield
      in OutputFormat::Json   then io.puts rows.to_json
      in OutputFormat::Ndjson then rows.each { |row| io.puts row.to_json }
      end
    end
  end
end
