# ===================
# ©AngelaMos | 2026
# check.cr
#
# 'cre check', which compares every credential with the policies once
#
# Made for CI, so exit code 1 means one thing only: a credential is overdue,
# matches several policies, breaks a match block or has a row that cannot be
# read. One that is due soon does not count. Whatever keeps it from finding that
# out gives 78, a database that does not answer as well as a binary without
# policies, because that one could never report anything. Log lines go to
# stderr, because stdout may carry JSON.
#
# Key exports:
#   Check - the command
#   Check::NoResult - why nobody can say whether there are violations
#
# Connects to:
#   finding.cr - judges a credential, for the daemon as well
#   output.cr - prints json and ndjson
#   bootstrap.cr - opens the database
#   cli.cr - runs it, and turns NoResult into 78
# ===================

require "../arguments"
require "../bootstrap"
require "../../explain"
require "../../policy/finding"

module CRE::Cli::Commands
  class Check
    class NoResult < Exception; end

    record Problem, credential_id : String, policy : String?, reason : String, occurred_at : Time

    def execute(argv : Array(String), io : IO) : Int32
      output_format = OutputFormat::Human
      db_flag = nil
      wanted = Arguments.parse(argv, io, "Usage: cre check [options]") do |parser|
        parser.on("--output=FORMAT", "human|json|ndjson") { |f| output_format = Output.parse_format(f) }
        parser.on("--db=URL", Bootstrap::DB_OPTION_HELP) { |u| db_flag = u }
      end
      return 0 unless wanted

      if CRE::Policy.registry.empty?
        raise Bootstrap::ConfigError.new("no policy is compiled into this binary, so check could never report a violation; add one under policies/ and rebuild")
      end

      Bootstrap.log_to_stderr
      problems = Bootstrap.with_existing_database(db_flag) do |persist|
        violations(persist) + unreadable(persist)
      end
      print(io, output_format, problems)
      problems.empty? ? 0 : 1
    rescue ex : UsageError | Bootstrap::ConfigError | CRE::Persistence::SchemaError
      raise ex
    rescue ex
      raise NoResult.new("check came to no result: #{CRE.explain(ex)}", cause: ex)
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
      rows = problems.map do |p|
        {
          "credential_id" => p.credential_id,
          "policy"        => p.policy,
          "reason"        => p.reason,
          "occurred_at"   => p.occurred_at.to_rfc3339,
        }
      end
      Output.print(io, output_format, rows) do
        io.puts problems.empty? ? "OK: no policy violations" : "VIOLATIONS (#{problems.size}):"
        problems.each do |p|
          io.puts "  - credential=#{p.credential_id} policy=#{p.policy || "(none)"} reason=#{p.reason}"
        end
      end
    end
  end
end
