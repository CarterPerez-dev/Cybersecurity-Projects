# ===================
# ©AngelaMos | 2026
# rotator.cr
#
# The contract of every rotator: generate, apply, verify, commit
#
# The old secret has to keep working until commit. verify returns false for a
# new secret that is wrong, and raises if it could not find out. needs_delivery?
# is true for a new secret that its consumer cannot find by itself, and
# next_tags names what the next rotation has to revoke. commits_by_rename? is
# true for a commit that replaces a file and sends no request. It runs while no
# other process can take over the rotation, and if it raises, it must have left
# the file as it was. After TIME_LIMIT another process may take over, so this
# one sends no request of a step after WORKING_TIME. The time in between is for
# withdrawing the new secret.
#
# Key exports:
#   Rotator - the four steps, and rollback_apply to withdraw a new secret
#   Rotator#random_value, whole_number_in - for the tags of a credential
#   RotatorError - says why a step cannot be done
#
# Connects to:
#   rotation_orchestrator.cr - runs the steps and keeps to both times
#   rotation_worker.cr - picks the rotator for a kind, and asks can_rotate?
#   daemon.cr, staged_file.cr - use TIME_LIMIT as well
#   random.cr - makes the values of random_value
# ===================

require "base64"
require "../crypto/random"
require "../domain/credential"
require "../domain/new_secret"

module CRE::Rotators
  class RotatorError < Exception; end

  abstract class Rotator
    TIME_LIMIT   = 15.minutes
    WORKING_TIME = 12.minutes

    DEFAULT_RANDOM_BYTES = 32
    FEWEST_RANDOM_BYTES  = 16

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

    def commits_by_rename? : Bool
      false
    end

    def next_tags(s : Domain::NewSecret, committed : Bool) : Hash(String, String)
      {} of String => String
    end

    protected def random_value(c : Domain::Credential, size_tag : String) : String
      size = whole_number_in(c, size_tag, DEFAULT_RANDOM_BYTES, from: FEWEST_RANDOM_BYTES)
      Base64.urlsafe_encode(CRE::Crypto::Random.bytes(size), padding: false)
    end

    protected def whole_number_in(c : Domain::Credential, tag : String, default : Int32, from : Int32) : Int32
      text = c.tag(tag)
      return default if text.nil?
      number = text.to_i?
      raise RotatorError.new("the '#{tag}' tag has to be a whole number from #{from} on, not '#{text}'") unless number && number >= from
      number
    end
  end
end
