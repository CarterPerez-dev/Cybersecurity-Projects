# ===================
# ©AngelaMos | 2026
# stop_signal_spec.cr
#
# Tests that a signal lets cre finish its rotation first
#
# The signal is sent while the fake Vault revokes the old login, in the middle
# of the last step. Vault only answers once cre has said that it will stop, so
# the rotation is never over before the signal.
#
# Tests:
#   INT, TERM and HUP with 'cre run', 'cre watch' and 'cre rotate'
#   The rotation also ends well when nobody reads the output any more
#   'cre tui-demo' ends before its time is up
#   Two signals at once are one request, and a later INT or TERM ends cre
#   One that comes just before that still finds its handler
#   A signal after the work does not change how cre ends
#   HUP has no effect in a process that nohup has started
#
# Connects to:
#   stop_signal.cr - the code under test
#   run.cr, watch.cr, rotate.cr, tui_demo.cr - wait for the signal
#   best_effort_output.cr - swallows what nobody reads
#   fake_vault.cr - tells when the last step has begun
#   cli.cr, daemon.cr (support) - send the signal, and make the policy
#   abandoned_output.cr - the output of a command whose reader has left
# ===================

require "../../spec_helper"
require "../../support/abandoned_output"
require "../../support/cli"
require "../../support/daemon"
require "../../support/fake_vault"

WebMock.allow_net_connect = false

private NOTICE = "a second signal quits at once"

private ENVIRONMENT = {
  "CRE_KEK_HEX" => CliSpec::KEK_HEX, "CRE_HMAC_KEY_HEX" => CliSpec::HMAC_KEY_HEX,
  "VAULT_ADDR" => FakeVault::ADDRESS, "VAULT_TOKEN" => "t",
}

private def noticed?(output : IO::Memory) : Bool
  lost = output.is_a?(AbandonedOutput) ? output.lost.to_s : ""
  output.to_s.includes?(NOTICE) || lost.includes?(NOTICE)
end

private def should_finish_a_rotation(signal : Signal, command : String, output : IO::Memory = IO::Memory.new) : Nil
  CliSpec.workspace(ENVIRONMENT) do |directory|
    File.write("login.json", "old login")
    vault = FakeVault.new
    committing = false
    vault.on_revoke = ->(_lease_id : String) do
      committing = true
      DaemonSpec.wait_until { noticed?(output) }
    end
    credential = FakeVault.credential({"current_lease_id" => "in-use", "deliver_to" => "#{directory}/login.json"}, created_at: Time.utc - 400.days)
    CliSpec.with_database(&.credentials.insert(credential))
    arguments = command == "rotate" ? [command, credential.id.to_s] : [command]

    result = CliSpec.run_until(signal, arguments, output: output) { DaemonSpec.wait_until { committing } }

    result.try(&.code).should eq 0
    vault.revoked.should eq ["in-use"]
    CliSpec.with_database do |persist|
      persist.rotations.in_flight.should be_empty
      persist.credentials.find(credential.id).not_nil!.last_rotated_at.should_not be_nil
      events = persist.audit.range(1_i64, persist.audit.latest_seq).map(&.event_type)
      events.should contain "rotation.completed"
    end
  end
end

describe CRE::Cli::StopSignal do
  around_each { |example| CliSpec.restoring_signals { example.run } }

  before_each do
    WebMock.reset
    CRE::Policy.clear_registry!
    CRE::Policy::REGISTRY << DaemonSpec.policy
  end

  after_each { CRE::Policy.clear_registry! }

  {"run", "watch"}.each do |command|
    {Signal::INT, Signal::TERM, Signal::HUP}.each do |signal|
      it "lets cre #{command} finish the rotation that is running when #{signal} arrives" do
        should_finish_a_rotation(signal, command)
      end
    end
  end

  {Signal::INT, Signal::TERM, Signal::HUP}.each do |signal|
    it "lets cre rotate finish when #{signal} arrives, and cre says so" do
      output = IO::Memory.new
      should_finish_a_rotation(signal, "rotate", output)
      output.to_s.should match /finishing the rotation first.*rotation completed/m
    end
  end

  {"run" => 1, "watch" => 1, "rotate" => 0}.each do |command, lines_read|
    it "lets cre #{command} finish its rotation when its output has lost its reader after line #{lines_read}" do
      should_finish_a_rotation(Signal::INT, command, AbandonedOutput.new(lines_read))
    end
  end

  it "ends cre tui-demo before its time is up, and without a signal the time does" do
    result = CliSpec.run_until(Signal::INT, "tui-demo", "--seconds=3600") do |screen|
      DaemonSpec.wait_until { !screen.empty? }
    end
    result.try(&.code).should eq 0
    CliSpec.run("tui-demo", "--seconds=0").code.should eq 0
  end

  {"timeout" => Signal::TERM, "a terminal that closes" => Signal::HUP}.each do |sender, signal|
    it "is one request when #{signal} comes twice, as from #{sender}" do
      notices = 0
      CRE::Cli::StopSignal.defer(-> { notices += 1; nil }) do
        start = Time.instant
        2.times { Process.signal(signal, Process.pid) }
        CliSpec.await_default_effect
        (Time.instant - start).should be >= CRE::Cli::StopSignal::ONE_REQUEST
      end
      notices.should eq 1
    end
  end

  it "ends the process at once when INT or TERM comes again later, but not for HUP" do
    CRE::Cli::StopSignal.defer(-> { }) do
      Process.signal(Signal::HUP, Process.pid)
      CliSpec.await_default_effect
      CliSpec.default_effect?(Signal::HUP).should be_false
    end
  end

  it "still has a handler for a signal that Crystal has received before the next one would end the process" do
    CRE::Cli::StopSignal.defer(-> { }) do
      Process.signal(Signal::INT, Process.pid)
      CliSpec.await_default_effect
      CRE::Cli::StopSignal::REPEATABLE.each(&.trap_handler?.should_not(be_nil))
    end
  end

  it "does not end the process when it comes after the work" do
    notices = 0
    CRE::Cli::StopSignal.defer(-> { notices += 1; nil }) { "done" }.should eq "done"
    Process.signal(Signal::TERM, Process.pid)
    DaemonSpec.wait_until { notices == 1 }
    CliSpec.await_default_effect
  end

  it "has no effect as HUP in a process that nohup has started" do
    Signal::HUP.ignore
    CRE::Cli::StopSignal.new
    Process.signal(Signal::HUP, Process.pid)
    Signal::HUP.trap_handler?.should be_nil
  end
end
