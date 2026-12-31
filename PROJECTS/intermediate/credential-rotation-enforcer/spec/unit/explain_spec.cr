# ===================
# ©AngelaMos | 2026
# explain_spec.cr
#
# Tests for the text that cre makes of an error and its causes
#
# Tests:
#   The messages of the causes follow the one of the error
#   A cause that the message already quotes is not repeated
#   Without any message, the text is the class of the error
#
# Connects to:
#   explain.cr - the code under test
# ===================

require "../spec_helper"
require "../../src/cre/explain"

describe CRE do
  describe ".explain" do
    it "puts the message of an error before the messages of its causes" do
      refused = DB::ConnectionRefused.new(cause: Exception.new("cannot connect", cause: Exception.new("no route to host")))
      CRE.explain(refused).should eq "cannot connect: no route to host"
      CRE.explain(Exception.new("query failed", cause: refused)).should eq "query failed: cannot connect: no route to host"
    end

    it "does not repeat a cause that the message already quotes" do
      cause = Exception.new("no space left on device")
      CRE.explain(Exception.new("cannot write app.env: no space left on device (disk 1)", cause: cause)).should eq "cannot write app.env: no space left on device (disk 1)"
    end

    it "falls back to the kind of error when nobody left a message" do
      CRE.explain(DB::PoolRetryAttemptsExceeded.new).should eq "DB::PoolRetryAttemptsExceeded"
      CRE.explain(Exception.new("")).should eq "Exception"
    end
  end
end
