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
        io.puts "unknown policy subcommand: #{sub}"
        64
      end
    end

    private def list(argv : Array(String), io : IO) : Int32
      _help_requested = false
      output_format = OutputFormat::Human
      OptionParser.parse(argv) do |parser|
        parser.banner = "Usage: cre policy list [options]"
        parser.on("--output=FORMAT", "human|json|ndjson") { |f| output_format = Output.parse_format(f) }
        parser.on("-h", "--help", "show this help") { _help_requested = true; io.puts parser }
      end
      return 0 if _help_requested

      policies = CRE::Policy.registry
      case output_format
      in OutputFormat::Human
        if policies.empty?
          io.puts "(no policies compiled in)"
        else
          io.puts "Compiled policies:"
          policies.each { |p| io.puts "  - #{p.name} (max_age=#{p.max_age}, enforce=#{p.enforce_action.to_s.underscore})" }
        end
      in OutputFormat::Json, OutputFormat::Ndjson
        rows = policies.map do |p|
          {
            "name"    => p.name,
            "max_age" => p.max_age.to_s,
            "enforce" => p.enforce_action.to_s.underscore,
            "warn_at" => p.warn_at.try(&.to_s),
          }
        end
        Output.print(io, output_format, rows)
      end
      0
    end

    private def show(argv : Array(String), io : IO) : Int32
      name = argv.shift?
      if name.nil?
        io.puts "usage: cre policy show <name>"
        return 64
      end
      policy = CRE::Policy.registry.find { |p| p.name == name }
      if policy.nil?
        io.puts "policy not found: #{name}"
        return 1
      end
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
