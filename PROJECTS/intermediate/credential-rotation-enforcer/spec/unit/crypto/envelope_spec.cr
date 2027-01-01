# ===================
# ©AngelaMos | 2026
# envelope_spec.cr
#
# Tests for sealing a secret under a KEK and opening it again
#
# The bytes of a secret that is already stored are in secret_store_spec.cr.
#
# Tests:
#   A sealed secret opens again and names its algorithm and its KEK version
#   It opens neither under another version of the KEK nor under another key
#   The error says whether the KEK or the secret is the problem
#   The same secret sealed twice gives two ciphertexts and two wrapped keys
#
# Connects to:
#   envelope.cr - the code under test
#   kek.cr - reads the KEK from a variable that the test sets
# ===================

require "../../spec_helper"
require "../../../src/cre/crypto/envelope"
require "../../../src/cre/crypto/kek"

private alias Envelope = CRE::Crypto::Envelope

private def envelope(digit : Char = '0', version : Int32 = 1) : Envelope
  ENV["KEK_TEST_HEX"] = digit.to_s * 64
  Envelope.new(CRE::Crypto::Kek::EnvKek.new("KEK_TEST_HEX", version: version))
ensure
  ENV.delete("KEK_TEST_HEX")
end

private def with_ciphertext(sealed : CRE::Crypto::SealedSecret, & : Bytes ->) : CRE::Crypto::SealedSecret
  ciphertext = sealed.ciphertext.dup
  yield ciphertext
  CRE::Crypto::SealedSecret.new(ciphertext, sealed.dek_wrapped, sealed.kek_version, sealed.algorithm_id)
end

describe Envelope do
  it "encrypts and decrypts with envelope" do
    plaintext = "very secret".to_slice
    aad = "ctx".to_slice

    sealed = envelope.seal(plaintext, aad)
    sealed.algorithm_id.should eq CRE::Crypto::ALGORITHM_AES_256_GCM
    sealed.kek_version.should eq 1

    envelope.open(sealed, aad).should eq plaintext
  end

  it "fails to open with mismatched AAD" do
    sealed = envelope.seal("plaintext".to_slice, "good-aad".to_slice)
    expect_raises(CRE::Crypto::Aead::AuthenticationError) { envelope.open(sealed, "bad-aad".to_slice) }
  end

  it "names both versions when the secret was sealed under another version of the KEK" do
    aad = "ctx".to_slice
    sealed = envelope(version: 1).seal("plaintext".to_slice, aad)
    expect_raises(Envelope::KekError, "kek version mismatch (sealed=1, kek=2)") { envelope(version: 2).open(sealed, aad) }
  end

  it "blames the KEK when it is another key under the same version" do
    aad = "ctx".to_slice
    sealed = envelope('1').seal("plaintext".to_slice, aad)
    expect_raises(Envelope::KekError, "the KEK does not open the key of this secret") { envelope('2').open(sealed, aad) }
  end

  it "does not blame the KEK when only the secret itself was changed" do
    aad = "ctx".to_slice
    sealed = with_ciphertext(envelope.seal("plaintext".to_slice, aad)) { |ciphertext| ciphertext[-1] ^= 1_u8 }
    error = expect_raises(CRE::Crypto::Aead::AuthenticationError) { envelope.open(sealed, aad) }
    error.message.should eq "AEAD authentication failed (tag mismatch / tampered ciphertext)"
  end

  it "produces different ciphertexts for the same plaintext (random DEK + nonce)" do
    aad = "x".to_slice
    a = envelope.seal("same".to_slice, aad)
    b = envelope.seal("same".to_slice, aad)
    a.ciphertext.should_not eq b.ciphertext
    a.dek_wrapped.should_not eq b.dek_wrapped
  end
end
