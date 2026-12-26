# ===================
# ©AngelaMos | 2026
# rotator.cr
# ===================

require "../domain/credential"
require "../domain/new_secret"

module CRE::Rotators
  class RotatorError < Exception; end

  abstract class Rotator
    # A rotation that began longer ago was cut off by a crash or a kill, and another one may start.
    # The slowest rotator sends five requests, which take nine minutes when every one of them runs
    # into its timeout and its retries (see http/retry.cr).
    TIME_LIMIT = 15.minutes

    abstract def kind : Symbol
    abstract def can_rotate?(c : Domain::Credential) : Bool

    abstract def generate(c : Domain::Credential) : Domain::NewSecret
    abstract def apply(c : Domain::Credential, s : Domain::NewSecret) : Nil
    abstract def verify(c : Domain::Credential, s : Domain::NewSecret) : Bool
    abstract def commit(c : Domain::Credential, s : Domain::NewSecret) : Nil

    # Default no-op; rotators override when apply() creates reversible side effects.
    def rollback_apply(c : Domain::Credential, s : Domain::NewSecret) : Nil
    end

    # True when the new secret is in no place its consumer reads. Such a rotation has to store the
    # secret and deliver it before commit revokes the old one, or the consumer is locked out.
    def needs_delivery? : Bool
      false
    end

    # The tags that tell the next rotation what to revoke: the secret issued here and, unless commit
    # succeeded, the old ones that are still valid.
    def next_tags(s : Domain::NewSecret, committed : Bool) : Hash(String, String)
      {} of String => String
    end
  end
end
