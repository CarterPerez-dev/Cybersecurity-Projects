# ===================
# ©AngelaMos | 2026
# stub_rotator.cr
#
# Rotator for specs that replaces nothing and remembers what it was asked
#
# By default every step succeeds at once, without a file and without a server.
# can_rotate: false has it decline every credential, verified: false has it fail
# at verify, and duration is the time that generate takes. With none it must not
# sleep: even a sleep of no time lets other fibers run, which a rotator that
# works on files never does.
#
# Key exports:
#   StubRotator - generated_for has the credential id of every call of generate
#   declined_credentials - the ids that it was asked about and declined
#
# Connects to:
#   rotator.cr - the contract of the four steps
#   rotation_worker_spec.cr, telegram_bot_spec.cr, channels_spec.cr - use it
# ===================

require "../../src/cre/rotators/rotator"

class StubRotator < CRE::Rotators::Rotator
  getter generated_for = [] of UUID
  getter declined_credentials = [] of UUID

  def initialize(@kind_sym : Symbol = :env_file, @can_rotate : Bool = true, @verified : Bool = true, @duration : Time::Span = Time::Span.zero)
  end

  def generate_count : Int32
    @generated_for.size
  end

  def kind : Symbol
    @kind_sym
  end

  def can_rotate?(c : CRE::Domain::Credential) : Bool
    @declined_credentials << c.id unless @can_rotate
    @can_rotate
  end

  def generate(c : CRE::Domain::Credential) : CRE::Domain::NewSecret
    @generated_for << c.id
    sleep @duration unless @duration.zero?
    CRE::Domain::NewSecret.new(plaintext: "x".to_slice)
  end

  def apply(c : CRE::Domain::Credential, s : CRE::Domain::NewSecret) : Nil
    _ = {c, s}
  end

  def verify(c : CRE::Domain::Credential, s : CRE::Domain::NewSecret) : Bool
    _ = {c, s}
    @verified
  end

  def commit(c : CRE::Domain::Credential, s : CRE::Domain::NewSecret) : Nil
    _ = {c, s}
  end
end
