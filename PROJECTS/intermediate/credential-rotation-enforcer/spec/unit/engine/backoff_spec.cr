# ===================
# ©AngelaMos | 2026
# backoff_spec.cr
#
# Tests for the pause after a failed rotation
#
# Tests:
#   It doubles with every failure, from one minute up to six hours
#   It ends when its time is up, and concerns one credential only
#   A success starts it over
#
# Connects to:
#   backoff.cr - the code under test
# ===================

require "../../spec_helper"
require "../../../src/cre/engine/backoff"

describe CRE::Engine::Backoff do
  it "doubles the wait with every failure, up to six hours" do
    backoff = CRE::Engine::Backoff.new
    id = UUID.random
    delays = Array.new(40) { backoff.failed(id) }
    delays.first(9).should eq [1, 2, 4, 8, 16, 32, 64, 128, 256].map(&.minutes)
    delays.skip(9).uniq!.should eq [6.hours]
  end

  it "ends a wait when its time is up" do
    backoff = CRE::Engine::Backoff.new
    id = UUID.random
    now = Time.instant
    backoff.active?(id, now).should be_false

    backoff.failed(id, now)

    backoff.active?(id, now + 59.seconds).should be_true
    backoff.active?(id, now + 60.seconds).should be_false
    backoff.active?(UUID.random, now).should be_false
  end

  it "starts from the beginning after a success" do
    backoff = CRE::Engine::Backoff.new
    id = UUID.random
    3.times { backoff.failed(id) }

    backoff.succeeded(id)

    backoff.active?(id).should be_false
    backoff.failed(id).should eq 1.minute
  end
end
