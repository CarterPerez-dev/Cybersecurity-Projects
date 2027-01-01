# ===================
# ©AngelaMos | 2026
# arguments.cr
#
# Reads the command line of one subcommand
#
# Every subcommand has --help, and none of them passes over an argument that it
# does not take. 'cre check backup.db' would report on another database
# otherwise, because that one has to be named with --db. An empty value is a
# mistake as well. It comes from --db="$DB" when DB is not set, and for SQLite
# an empty name is a database that is gone when the program ends.
#
# Key exports:
#   Arguments - parse for the options, and readers for the values of some
#   UsageError - a mistake in the command line, which ends cre with 64
#
# Connects to:
#   commands/ - every command reads its options with parse
#   output.cr - raises UsageError for a format that there is not
#   cli.cr - turns UsageError into the exit code
# ===================

require "option_parser"
require "uuid"

module CRE::Cli
  class UsageError < Exception; end

  module Arguments
    def self.parse(argv : Array(String), io : IO, banner : String, argument : String? = nil, & : OptionParser ->) : Bool
      help_requested = false
      parser = OptionParser.new
      parser.banner = banner
      yield parser
      parser.on("-h", "--help", "show this help") { help_requested = true }
      empty = argv.find(&.scrub.matches?(/\A(--[a-z-]+=)?\z/))
      raise UsageError.new("#{empty.rchop('=').presence || "an argument"} is empty") if empty
      parser.parse(argv)
      if help_requested
        io.puts parser
        return false
      end

      raise UsageError.new("#{argument} is missing") if argument && argv.empty?
      unexpected = argument ? argv[1]? : argv.first?
      raise UsageError.new("unexpected argument: #{unexpected}") if unexpected
      true
    rescue ex : OptionParser::Exception | UsageError
      raise UsageError.new("#{ex.message}\n#{banner}", cause: ex)
    end

    def self.parse(argv : Array(String), io : IO, banner : String, argument : String? = nil) : Bool
      parse(argv, io, banner, argument) { |_parser| }
    end

    def self.whole_number(option : String, text : String, from : Int32) : Int32
      number = text.to_i?
      raise UsageError.new("#{option} takes a whole number from #{from} on, not '#{text}'") unless number && number >= from
      number
    end

    def self.credential_id(text : String) : UUID
      UUID.parse?(text) || raise UsageError.new("not a credential id: #{text}")
    end
  end
end
