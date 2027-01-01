# ===================
# ©AngelaMos | 2026
# stub_rotator.cr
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
    # Even a sleep of no time lets other fibers run, which a rotator that works on files never does.
    sleep @duration unless @duration.zero?
    CRE::Domain::NewSecret.new(ciphertext: "x".to_slice)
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
