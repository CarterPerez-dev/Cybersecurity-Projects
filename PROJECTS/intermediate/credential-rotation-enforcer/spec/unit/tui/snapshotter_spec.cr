# ===================
# ©AngelaMos | 2026
# snapshotter_spec.cr
#
# Tests for what the screen learns from the database
#
# Tests:
#   Credentials that are due soon and overdue ones are counted
#   One that two policies match is overdue once it is so for one of them
#   Completed rotations count for 24 hours, failed ones do not
#   A rotation whose end was missed leaves the screen, a running one stays
#
# Connects to:
#   snapshotter.cr - the code under test
#   daemon.cr (support) - makes the database, the credentials, the policies
# ===================

require "../../spec_helper"
require "../../support/daemon"
require "../../../src/cre/tui/snapshotter"

private def counts(policies : Array(CRE::Policy::Policy), *ages : Time::Span) : {Int32, Int32, Int32}
  state = CRE::Tui::State.new
  DaemonSpec.database(*ages.map { |age| DaemonSpec.credential(age: age) }) do |persist|
    CRE::Tui::Snapshotter.new(state, persist, policies).refresh
  end
  {state.creds_total, state.due_now, state.overdue}
end

private def rotation(state : CRE::Persistence::RotationState, ended_at : Time = Time.utc) : CRE::Persistence::RotationRecord
  CRE::Persistence::RotationRecord.new(
    id: UUID.random, credential_id: UUID.random, rotator_kind: :env_file, state: state,
    started_at: ended_at, completed_at: ended_at, failure_reason: nil,
  )
end

describe CRE::Tui::Snapshotter do
  it "counts credentials that are due soon and overdue ones" do
    policy = DaemonSpec.policy(&.warn_at(25.days))
    counts([policy], 1.day, 27.days, 40.days, 50.days).should eq({4, 1, 2})
  end

  it "counts a credential that two policies match as overdue once it is for one of them, whichever comes last" do
    monthly, yearly = DaemonSpec.policy("monthly"), DaemonSpec.policy("yearly", 365.days)
    counts([monthly, yearly], 1.day).should eq({1, 0, 0})
    counts([monthly, yearly], 40.days).should eq({1, 0, 1})
    counts([yearly, monthly], 40.days).should eq({1, 0, 1})
  end

  it "counts the rotations that were completed in the last 24 hours, before the TUI was started too" do
    DaemonSpec.database do |persist|
      {1.hour, 23.hours, 2.days}.each { |age| persist.rotations.insert(rotation(:completed, Time.utc - age)) }
      persist.rotations.insert(rotation(:failed, Time.utc - 1.hour))
      state = CRE::Tui::State.new
      CRE::Tui::Snapshotter.new(state, persist, [] of CRE::Policy::Policy).refresh
      state.completed_24h.should eq 2
    end
  end

  it "takes a rotation off the screen whose end was dropped, and no other one" do
    DaemonSpec.database do |persist|
      finished, running = rotation(:completed), rotation(:generating)
      state = CRE::Tui::State.new
      {finished, running}.each do |record|
        persist.rotations.insert(record)
        state.apply(CRE::Events::RotationStarted.new(record.credential_id, record.id, "env_file"))
      end

      CRE::Tui::Snapshotter.new(state, persist, [] of CRE::Policy::Policy).refresh

      state.active.keys.should eq [running.credential_id]
    end
  end
end
