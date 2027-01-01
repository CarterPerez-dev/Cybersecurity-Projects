# ===================
# ©AngelaMos | 2026
# state_spec.cr
#
# Tests for what an event changes on the screen
#
# Tests:
#   A rotation moves on with its steps, and is gone once it has completed
#   Its progress follows from the step, whatever events were lost before
#   A failed rotation is listed as such
#   An event is listed with the time at which it happened
#   Only the last 20 events are kept
#
# Connects to:
#   state.cr - the code under test
#   credential_events.cr - most of the events
# ===================

require "../../spec_helper"
require "../../support/daemon"
require "../../../src/cre/tui/state"
require "../../../src/cre/events/credential_events"

describe CRE::Tui::State do
  it "tracks active rotations through their step lifecycle" do
    state = CRE::Tui::State.new
    cred_id = UUID.random
    rot_id = UUID.random

    state.apply(CRE::Events::RotationStarted.new(cred_id, rot_id, "env_file"))
    state.active[cred_id]?.should_not be_nil
    state.active[cred_id].step.should eq "starting"
    state.active[cred_id].progress.should eq 0

    state.apply(CRE::Events::RotationStepCompleted.new(cred_id, rot_id, :generate))
    state.active[cred_id].progress.should eq 1
    state.active[cred_id].step.should eq "generate"

    state.apply(CRE::Events::RotationStepCompleted.new(cred_id, rot_id, :apply))
    state.apply(CRE::Events::RotationStepCompleted.new(cred_id, rot_id, :verify))
    state.apply(CRE::Events::RotationStepCompleted.new(cred_id, rot_id, :commit))
    state.active[cred_id].progress.should eq 4

    state.apply(CRE::Events::RotationCompleted.new(cred_id, rot_id))
    state.active.has_key?(cred_id).should be_false
    state.recent.size.should eq 1
    state.recent.first.label.should eq "ok"
  end

  it "dates an event with the time at which it happened, not with the one at which it arrived" do
    state = CRE::Tui::State.new
    event = CRE::Events::RotationCompleted.new(UUID.random, UUID.random)
    DaemonSpec.wait_until { Time.utc > event.occurred_at }

    state.apply(event)

    state.recent.first.occurred_at.should eq event.occurred_at
  end

  it "shows the step that a rotation has reached, whatever events were dropped on the way" do
    state = CRE::Tui::State.new
    id = UUID.random
    state.apply(CRE::Events::RotationStarted.new(id, UUID.random, "env_file"))

    state.apply(CRE::Events::RotationStepCompleted.new(id, UUID.random, :verify))
    state.active[id].progress.should eq 3
    state.apply(CRE::Events::RotationStepStarted.new(id, UUID.random, :apply))
    state.active[id].progress.should eq 1
  end

  it "records failed rotations" do
    state = CRE::Tui::State.new
    cred_id = UUID.random
    state.apply(CRE::Events::RotationFailed.new(cred_id, UUID.random, "boom"))
    state.recent.first.label.should eq "fail"
    state.recent.first.summary.should contain "FAILED"
  end

  it "trims recent events to MAX_RECENT_EVENTS" do
    state = CRE::Tui::State.new
    25.times do |i|
      state.apply(CRE::Events::AlertRaised.new(CRE::Events::Severity::Info, "msg-#{i}"))
    end
    state.recent.size.should eq CRE::Tui::State::MAX_RECENT_EVENTS
    state.recent.first.summary.should contain "msg-5"
    state.recent.last.summary.should contain "msg-24"
  end
end
