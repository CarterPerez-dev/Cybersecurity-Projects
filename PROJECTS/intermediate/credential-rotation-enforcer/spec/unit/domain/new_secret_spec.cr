# ===================
# ©AngelaMos | 2026
# new_secret_spec.cr
#
# Tests for what a rotator returns from generate
#
# Tests:
#   It keeps its bytes and its metadata, and is dated with the current time
#   Without metadata it has an empty hash
#
# Connects to:
#   new_secret.cr - the code under test
# ===================

require "../../spec_helper"
require "../../../src/cre/domain/new_secret"

describe CRE::Domain::NewSecret do
  it "wraps plaintext + metadata + timestamp" do
    s = CRE::Domain::NewSecret.new(
      plaintext: "abc".to_slice,
      metadata: {"version_id" => "v123"},
    )
    s.plaintext.should eq "abc".to_slice
    s.metadata["version_id"].should eq "v123"
    s.generated_at.should be_close(Time.utc, 5.seconds)
  end

  it "defaults metadata to empty hash" do
    s = CRE::Domain::NewSecret.new(plaintext: Bytes.new(8))
    s.metadata.should be_empty
  end

  it "plaintext is exposed as Bytes" do
    s = CRE::Domain::NewSecret.new(plaintext: Bytes[1, 2, 3])
    s.plaintext.size.should eq 3
  end
end
