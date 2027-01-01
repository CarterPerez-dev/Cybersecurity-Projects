# ===================
# ©AngelaMos | 2026
# merkle_spec.cr
#
# Tests for the Merkle root of a batch
#
# node says once more how two hashes become one. Every stored batch depends on
# it, so a root that is only different from others does not prove enough.
#
# Tests:
#   A single leaf is its own root
#   The same leaves give the same root, other leaves another one
#   Leaves are hashed in pairs, in order, and one without a partner moves up
#   An empty list raises
#
# Connects to:
#   merkle.cr - the code under test
# ===================

require "../../spec_helper"
require "../../../src/cre/audit/merkle"

private def node(left : Bytes, right : Bytes) : Bytes
  OpenSSL::Digest.new("SHA256").update(left).update(right).final
end

describe CRE::Audit::Merkle do
  it "single leaf root equals the leaf" do
    leaf = "x".to_slice
    CRE::Audit::Merkle.root([leaf]).should eq leaf
  end

  it "balanced tree root is deterministic" do
    leaves = ["a", "b", "c", "d"].map(&.to_slice)
    r1 = CRE::Audit::Merkle.root(leaves)
    r2 = CRE::Audit::Merkle.root(leaves)
    r1.should eq r2
    r1.size.should eq 32
  end

  it "different leaves produce different roots" do
    a = CRE::Audit::Merkle.root(["a", "b"].map(&.to_slice))
    b = CRE::Audit::Merkle.root(["a", "c"].map(&.to_slice))
    a.should_not eq b
  end

  it "hashes the leaves in pairs and in order" do
    a, b, c, d = {"a", "b", "c", "d"}.map(&.to_slice)
    CRE::Audit::Merkle.root([a, b, c, d]).should eq node(node(a, b), node(c, d))
  end

  it "moves a leaf without a partner up as it is, on every level" do
    a, b, c, d, e = {"a", "b", "c", "d", "e"}.map(&.to_slice)
    CRE::Audit::Merkle.root([a, b, c]).should eq node(node(a, b), c)
    CRE::Audit::Merkle.root([a, b, c, d, e]).should eq node(node(node(a, b), node(c, d)), e)
  end

  it "raises on empty input" do
    expect_raises(ArgumentError) { CRE::Audit::Merkle.root([] of Bytes) }
  end
end
