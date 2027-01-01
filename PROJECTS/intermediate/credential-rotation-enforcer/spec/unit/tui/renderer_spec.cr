# ===================
# ©AngelaMos | 2026
# renderer_spec.cr
#
# Tests for a frame of the screen, drawn into memory and read as text
#
# Tests:
#   Every panel is there, also when there is nothing to show
#   A rotation shows its rotator and its step, whatever events were lost
#   Recent events are listed
#   All lines are equally wide, and every number stands under its heading
#   What a taller frame has left below is cleared
#
# Connects to:
#   renderer.cr - the code under test
#   state.cr - what is drawn
# ===================

require "../../spec_helper"
require "../../../src/cre/tui/renderer"
require "../../../src/cre/events/credential_events"

describe CRE::Tui::Renderer do
  it "renders the layout with header + panels" do
    state = CRE::Tui::State.new(kek_version: 3)
    io = IO::Memory.new
    CRE::Tui::Renderer.new(state, io, use_color: false).render

    out = CRE::Tui::Ansi.strip(io.to_s)
    out.should contain "Credential Rotation Enforcer"
    out.should contain "STATUS"
    out.should contain "Active Rotations"
    out.should contain "Recent Events"
    out.should contain "(no active rotations)"
    out.should contain "(no events yet)"
    out.should contain "v3"
  end

  it "renders active rotations" do
    state = CRE::Tui::State.new
    cred_id = UUID.random
    state.apply(CRE::Events::RotationStarted.new(cred_id, UUID.random, "aws_secretsmgr"))
    state.apply(CRE::Events::RotationStepCompleted.new(cred_id, UUID.random, :generate))
    state.apply(CRE::Events::RotationStepCompleted.new(cred_id, UUID.random, :apply))

    io = IO::Memory.new
    CRE::Tui::Renderer.new(state, io, use_color: false).render
    out = CRE::Tui::Ansi.strip(io.to_s)
    out.should contain "aws_secretsmgr"
    out.should contain "step 2/4"
  end

  it "renders a rotation when the end of the one before it and its own start were dropped" do
    state = CRE::Tui::State.new
    id = UUID.random
    state.apply(CRE::Events::RotationStarted.new(id, UUID.random, "env_file"))
    {:generate, :apply, :verify, :commit, :generate}.each do |step|
      state.apply(CRE::Events::RotationStepCompleted.new(id, UUID.random, step))
    end

    io = IO::Memory.new
    CRE::Tui::Renderer.new(state, io, use_color: false).render
    io.to_s.should contain "step 1/4: generate"
  end

  it "renders recent events with timestamps" do
    state = CRE::Tui::State.new
    cred_id = UUID.random
    state.apply(CRE::Events::RotationCompleted.new(cred_id, UUID.random))
    state.apply(CRE::Events::PolicyViolation.new(cred_id, "p1", "stale"))

    io = IO::Memory.new
    CRE::Tui::Renderer.new(state, io, use_color: false).render
    out = CRE::Tui::Ansi.strip(io.to_s)
    out.should contain "rotation completed"
    out.should contain "p1"
  end

  it "draws an even frame, puts every number under its heading and clears what a taller frame has left below" do
    state = CRE::Tui::State.new(kek_version: 3)
    state.update_counts(creds_total: 11, due_now: 22, overdue: 33, completed_24h: 44)
    io = IO::Memory.new
    CRE::Tui::Renderer.new(state, io, use_color: false).render

    *frame, _footer = CRE::Tui::Ansi.strip(io.to_s).lines
    frame.map(&.size).uniq!.should eq [CRE::Tui::Renderer::WIDTH]
    headings, values = frame[3], frame[4]
    {"CREDS" => "11", "DUE-NOW" => "22", "OVERDUE" => "33", "ROTATED-24h" => "44", "KEK" => "v3"}.each do |heading, value|
      values.index(value).should eq headings.index(heading)
    end
    io.to_s.should end_with CRE::Tui::Ansi::CLEAR_BELOW
  end
end
