# ===================
# ©AngelaMos | 2026
# signing_spec.cr
#
# Tests for the Ed25519 signatures of the audit log
#
# The keys, the message and the signature are those of TEST 2 in section 7.1 of
# RFC 8032.
#
# Tests:
#   The public key and the signature are the ones that the RFC gives
#   A signature is refused once the message or the signature was changed
#   A key of another size is an error
#
# Connects to:
#   signing.cr - the code under test
# ===================

require "../../spec_helper"
require "../../../src/cre/audit/signing"

private alias Signing = CRE::Audit::Signing

private PRIVATE_KEY = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb".hexbytes
private PUBLIC_KEY  = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c".hexbytes
private MESSAGE     = "72".hexbytes
private SIGNATURE   = "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00".hexbytes

describe Signing do
  it "derives the public key and signs as the RFC says" do
    signer = Signing::Ed25519Signer.new(PRIVATE_KEY)

    signer.public_key.should eq PUBLIC_KEY
    signer.sign(MESSAGE).should eq SIGNATURE
    Signing::Ed25519Verifier.new(PUBLIC_KEY).verify(MESSAGE, SIGNATURE).should be_true
  end

  it "rejects tampered message" do
    Signing::Ed25519Verifier.new(PUBLIC_KEY).verify("tampered".to_slice, SIGNATURE).should be_false
  end

  it "rejects a signature that was changed or cut short" do
    changed = SIGNATURE.dup
    changed[0] ^= 0x01_u8
    verifier = Signing::Ed25519Verifier.new(PUBLIC_KEY)

    verifier.verify(MESSAGE, changed).should be_false
    verifier.verify(MESSAGE, SIGNATURE[0, 63]).should be_false
  end

  it "takes no key of another size" do
    expect_raises(ArgumentError, "private key must be 32 bytes") { Signing::Ed25519Signer.new(PRIVATE_KEY[0, 31]) }
    expect_raises(ArgumentError, "public key must be 32 bytes") { Signing::Ed25519Verifier.new(PUBLIC_KEY[0, 31]) }
  end
end
