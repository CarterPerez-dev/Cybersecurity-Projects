# ===================
# ©AngelaMos | 2026
# rotator.cr
#
# The contract of every rotator: generate, apply, verify, commit
#
# The old secret has to keep working until commit. needs_delivery? is true for a
# new secret that its consumer cannot find by itself, and next_tags names what
# the next rotation has to revoke. After TIME_LIMIT another rotation may start,
# so it has to be longer than the slowest one. With the default timeouts and
# three attempts each, the five requests of the AWS rotator can take almost nine
# minutes.
#
# Key exports:
#   Rotator - the four steps, and rollback_apply to withdraw a new secret
#   RotatorError - says why a step cannot be done
#
# Connects to:
#   rotation_orchestrator.cr - runs the steps
#   rotation_worker.cr - picks the rotator for a kind, and asks can_rotate?
#   daemon.cr, staged_file.cr - use TIME_LIMIT as well
# ===================

require "../domain/credential"
require "../domain/new_secret"

module CRE::Rotators
  class RotatorError < Exception; end

  abstract class Rotator
    TIME_LIMIT = 15.minutes

    abstract def kind : Symbol
    abstract def can_rotate?(c : Domain::Credential) : Bool

    abstract def generate(c : Domain::Credential) : Domain::NewSecret
    abstract def apply(c : Domain::Credential, s : Domain::NewSecret) : Nil
    abstract def verify(c : Domain::Credential, s : Domain::NewSecret) : Bool
    abstract def commit(c : Domain::Credential, s : Domain::NewSecret) : Nil

    def rollback_apply(c : Domain::Credential, s : Domain::NewSecret) : Nil
    end

    def needs_delivery? : Bool
      false
    end

    def next_tags(s : Domain::NewSecret, committed : Bool) : Hash(String, String)
      {} of String => String
    end
  end
end
