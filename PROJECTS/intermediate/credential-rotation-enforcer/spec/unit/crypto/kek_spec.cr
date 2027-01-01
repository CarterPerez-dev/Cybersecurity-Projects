# ===================
# ©AngelaMos | 2026
# kek_spec.cr
#
# Tests for reading the KEK from an environment variable
#
# Tests:
#   64 hex characters give a key of 32 bytes, with its version
#   Any other value and a missing variable raise InvalidKekError
#   The error names the variable and keeps its value to itself
#
# Connects to:
#   kek.cr - the code under test
# ===================

require "../../spec_helper"
require "../../../src/cre/crypto/kek"

describe CRE::Crypto::Kek do
  it "loads a 32-byte KEK from env hex" do
    hex = "0" * 64
    ENV["TEST_KEK_HEX"] = hex
    kek = CRE::Crypto::Kek::EnvKek.new("TEST_KEK_HEX", version: 1)
    kek.bytes.size.should eq 32
    kek.version.should eq 1
  ensure
    ENV.delete("TEST_KEK_HEX")
  end

  {"abcd", "hunter2!" * 8}.each do |value|
    it "names the variable and keeps its value to itself when that is no key (#{value.size} characters)" do
      ENV["BAD_KEK"] = value
      error = expect_raises(CRE::Crypto::Kek::InvalidKekError, "BAD_KEK must be 64 hex characters") do
        CRE::Crypto::Kek::EnvKek.new("BAD_KEK", version: 1)
      end
      error.message.to_s.should_not contain value
    ensure
      ENV.delete("BAD_KEK")
    end
  end

  it "raises on missing env var" do
    expect_raises(CRE::Crypto::Kek::InvalidKekError, "DOES_NOT_EXIST_XYZ_KEK is not set") do
      CRE::Crypto::Kek::EnvKek.new("DOES_NOT_EXIST_XYZ_KEK", version: 1)
    end
  end
end
