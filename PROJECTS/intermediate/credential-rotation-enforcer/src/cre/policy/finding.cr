# ===================
# ©AngelaMos | 2026
# finding.cr
# ===================

require "./policy"
require "../domain/credential"

module CRE::Policy
  # What the policies have to say about one credential. The daemon acts on findings, 'cre check' and
  # the TUI show them, and all three get them from here, so that they never disagree.
  record Finding, kind : Kind, credential : Domain::Credential, policies : Array(Policy), reason : String do
    enum Kind
      DueSoon
      Overdue
      Conflict
      MatcherError
    end

    def self.all(credentials : Array(Domain::Credential), policies : Array(Policy), now : Time) : Array(Finding)
      credentials.compact_map { |credential| self.for(credential, policies, now) }
    end

    # When more than one policy matches, none is picked: that would leave it to the order in which
    # the files were compiled. A credential that is not due yet is reported too, so that the mistake
    # is found in time.
    def self.for(c : Domain::Credential, policies : Array(Policy), now : Time) : Finding?
      matching = policies.select do |policy|
        policy.matches?(c)
      rescue ex
        return new(:matcher_error, c, [policy], "policy '#{policy.name}' cannot be applied: #{ex.message}")
      end
      return if matching.empty?

      names = matching.map(&.name).join(", ")
      return new(:conflict, c, matching, "matches #{matching.size} policies (#{names}), so none of them is enforced") if matching.size > 1

      policy = matching.first
      if policy.overdue?(c, now)
        new(:overdue, c, matching, "credential exceeded max_age=#{policy.max_age} (rotation_anchor #{c.rotation_anchor.to_rfc3339})")
      elsif policy.in_warning_window?(c, now)
        new(:due_soon, c, matching, "is due for rotation at #{(c.rotation_anchor + policy.max_age).to_rfc3339} (policy '#{policy.name}', max_age=#{policy.max_age})")
      end
    end

    def violation? : Bool
      !kind.due_soon?
    end
  end
end
