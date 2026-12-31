# ===================
# ©AngelaMos | 2026
# check.cr
#
# 'cre check', which compares every credential with the policies once
#
# Made for CI, but exit code 1 can mean two things. Either a credential is
# overdue, matches several policies, breaks a match block or has a row that
# cannot be read. Or cre ran into an error, such as a database that does not
# answer, and the output begins with 'error:'. A credential that is due soon
# does not count. In a binary without policies it ends with 78, because it could
# never report anything. Log lines go to stderr, because stdout may carry JSON.
#
# Connects to:
#   finding.cr - judges a credential, for the daemon as well
#   output.cr - prints json and ndjson
#   bootstrap.cr - opens the database
#   cli.cr - runs it
# ===================

require "../bootstrap"
require "../../policy/finding"

module CRE::Cli::Commands
  class Check
    record Problem, credential_id : String, policy : String?, reason : String, occurred_at : Time

    def execute(argv : Array(String), io : IO) : Int32
      _help_requested = false
      output_format = OutputFormat::Human
      db_flag = nil

      OptionParser.parse(argv) do |parser|
        parser.banner = "Usage: cre check [options]"
        parser.on("--output=FORMAT", "human|json|ndjson") { |f| output_format = Output.parse_format(f) }
        parser.on("--db=URL", Bootstrap::DB_OPTION_HELP) { |u| db_flag = u }
        parser.on("-h", "--help", "show this help") { _help_requested = true; io.puts parser }
      end
      return 0 if _help_requested

      if CRE::Policy.registry.empty?
        raise Bootstrap::ConfigError.new("no policy is compiled into this binary, so check could never report a violation; add one under policies/ and rebuild")
      end

      Bootstrap.log_to_stderr
      problems = Bootstrap.with_existing_database(db_flag) do |persist|
        violations(persist) + unreadable(persist)
      end
      print(io, output_format, problems)
      problems.empty? ? 0 : 1
    end

    private def violations(persist : CRE::Persistence::Persistence) : Array(Problem)
      now = Time.utc
      CRE::Policy::Finding.all(persist.credentials.all, CRE::Policy.registry, now).select(&.violation?).map do |finding|
        Problem.new(finding.credential.id.to_s, finding.policies.map(&.name).join(", "), finding.reason, now)
      end
    end

    private def unreadable(persist : CRE::Persistence::Persistence) : Array(Problem)
      persist.credentials.unreadable.map do |row|
        Problem.new(row.id, nil, "row cannot be read, so no policy was applied: #{row.error}", Time.utc)
      end
    end

    private def print(io : IO, output_format : OutputFormat, problems : Array(Problem)) : Nil
      case output_format
      in OutputFormat::Human
        if problems.empty?
          io.puts "OK: no policy violations"
        else
          io.puts "VIOLATIONS (#{problems.size}):"
          problems.each do |p|
            io.puts "  - credential=#{p.credential_id} policy=#{p.policy || "(none)"} reason=#{p.reason}"
          end
        end
      in OutputFormat::Json, OutputFormat::Ndjson
        rows = problems.map do |p|
          {
            "credential_id" => p.credential_id,
            "policy"        => p.policy,
            "reason"        => p.reason,
            "occurred_at"   => p.occurred_at.to_rfc3339,
          }
        end
        Output.print(io, output_format, rows)
      end
    end
  end
end
