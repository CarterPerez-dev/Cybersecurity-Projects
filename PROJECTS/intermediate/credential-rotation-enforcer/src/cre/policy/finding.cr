# ===================
# ©AngelaMos | 2026
# finding.cr
#
# What the policies have to say about one credential
#
# The daemon, 'cre check' and the screen all get their findings from here, so
# they never disagree. If several policies match, none is enforced, because the
# choice would depend on the order in which the files were compiled. That and a
# match block that raises are found at any age, not only once a rotation is due.
#
# Key exports:
#   Finding - for judges one credential, all judges a list of them
#   Finding::Kind - every kind but DueSoon counts as a violation
#
# Connects to:
#   policy.cr - matches?, overdue? and in_warning_window?
#   evaluator.cr - turns findings into events
#   check.cr, snapshotter.cr - list them and count them
# ===================

require "./policy"
require "../domain/credential"
require "../explain"

module CRE::Policy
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

    def self.for(c : Domain::Credential, policies : Array(Policy), now : Time) : Finding?
      matching = policies.select do |policy|
        policy.matches?(c)
      rescue ex
        return new(:matcher_error, c, [policy], "policy '#{policy.name}' cannot be applied: #{CRE.explain(ex)}")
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
