# ===================
# ©AngelaMos | 2026
# output.cr
#
# Output formats of 'cre check' and 'cre policy list'
#
# json prints all rows as one array, ndjson prints one object per line. The
# human text is different in each command, so they write it themselves. A name
# that is no format raises, and cre then ends with exit code 1.
#
# Key exports:
#   OutputFormat - Human, Json or Ndjson
#   Output - parse_format reads the value of --output, print writes the rows
#
# Connects to:
#   check.cr, policy.cr (commands) - take --output
#   cli.cr - loads this file for them
# ===================

require "json"

module CRE::Cli
  enum OutputFormat
    Human
    Json
    Ndjson
  end

  module Output
    def self.parse_format(s : String) : OutputFormat
      case s.downcase
      when "human"  then OutputFormat::Human
      when "json"   then OutputFormat::Json
      when "ndjson" then OutputFormat::Ndjson
      else
        raise "unknown output format: #{s} (valid: human, json, ndjson)"
      end
    end

    def self.print(io : IO, format : OutputFormat, data) : Nil
      case format
      in OutputFormat::Human
        io.puts data.to_s
      in OutputFormat::Json
        io.puts data.to_json
      in OutputFormat::Ndjson
        if data.is_a?(Array)
          data.each { |row| io.puts row.to_json }
        else
          io.puts data.to_json
        end
      end
    end
  end
end
