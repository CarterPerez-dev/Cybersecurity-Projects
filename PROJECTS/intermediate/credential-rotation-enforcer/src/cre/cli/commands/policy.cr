# ===================
# ©AngelaMos | 2026
# policy.cr
#
# 'cre policy list' and 'cre policy show'
#
# Policies are compiled in, so this shows what a binary really enforces.
# Actions and channels are spelled the way a policy file spells them. A policy
# without notify_via tells every channel, and show says so.
#
# Connects to:
#   policy.cr (policy) - registry holds the compiled policies
#   output.cr - prints the list as json or ndjson
#   cli.cr - runs it
# ===================

require "../arguments"
require "../../policy/policy"

module CRE::Cli::Commands
  class Policy
    USAGE = <<-USAGE
    Usage: cre policy list [--output=human|json|ndjson]
           cre policy show <name>
    USAGE

    def execute(argv : Array(String), io : IO) : Int32
      sub = argv.shift?
      case sub
      when "list" then list(argv, io)
      when "show" then show(argv, io)
      when nil, "--help", "-h"
        io.puts USAGE
        0
      else
        raise UsageError.new("unknown policy subcommand: #{sub}\n#{USAGE}")
      end
    end

    private def list(argv : Array(String), io : IO) : Int32
      output_format = OutputFormat::Human
      wanted = Arguments.parse(argv, io, "Usage: cre policy list [options]") do |parser|
        parser.on("--output=FORMAT", "human|json|ndjson") { |f| output_format = Output.parse_format(f) }
      end
      return 0 unless wanted

      policies = CRE::Policy.registry
      rows = policies.map do |p|
        {
          "name"    => p.name,
          "max_age" => p.max_age.to_s,
          "enforce" => p.enforce_action.to_s.underscore,
          "warn_at" => p.warn_at.try(&.to_s),
        }
      end
      Output.print(io, output_format, rows) do
        io.puts policies.empty? ? "(no policies compiled in)" : "Compiled policies:"
        policies.each { |p| io.puts "  - #{p.name} (max_age=#{p.max_age}, enforce=#{p.enforce_action.to_s.underscore})" }
      end
      0
    end

    private def show(argv : Array(String), io : IO) : Int32
      return 0 unless Arguments.parse(argv, io, "Usage: cre policy show <name>", "<name>")

      name = argv.first
      policy = CRE::Policy.registry.find { |p| p.name == name }
      raise "policy not found: #{name}" if policy.nil?
      io.puts "name:    #{policy.name}"
      io.puts "desc:    #{policy.description || "(none)"}"
      io.puts "max_age: #{policy.max_age}"
      io.puts "warn_at: #{policy.warn_at || "(none)"}"
      io.puts "enforce: #{policy.enforce_action.to_s.underscore}"
      io.puts "notify:  #{policy.notify_channels.empty? ? "(every channel)" : policy.notify_channels.map(&.to_s.underscore).join(", ")}"
      0
    end
  end
end
