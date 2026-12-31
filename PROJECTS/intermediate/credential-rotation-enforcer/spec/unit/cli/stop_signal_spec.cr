# ===================
# ©AngelaMos | 2026
# stop_signal_spec.cr
#
# Tests that a signal lets cre finish its rotation first
#
# The signal is sent while the fake Vault revokes the old login, in the middle
# of the last step. The test about output that nobody reads needs Crystal 1.22,
# and an older compiler leaves it out without a word.
#
# Tests:
#   INT and TERM with 'cre run' and 'cre watch', and HUP too with 'cre rotate'
#   'cre tui-demo' ends before its time is up
#   Every handler is gone after the first signal, and after the work
#
# Connects to:
#   stop_signal.cr - the code under test
#   run.cr, watch.cr, rotate.cr, tui_demo.cr - wait for the signal
#   fake_vault.cr - tells when the last step has begun
#   cli.cr, daemon.cr (support) - send the signal, and make the policy
# ===================

require "../../spec_helper"
require "../../support/cli"
require "../../support/daemon"
require "../../support/fake_vault"

WebMock.allow_net_connect = false

private ENVIRONMENT = {
  "CRE_KEK_HEX" => CliSpec::KEK_HEX, "CRE_HMAC_KEY_HEX" => CliSpec::HMAC_KEY_HEX,
  "VAULT_ADDR" => FakeVault::ADDRESS, "VAULT_TOKEN" => "t",
}

private def should_finish_a_rotation(& : CRE::Domain::Credential, Channel(Nil) -> CliSpec::Result?) : CliSpec::Result
  result = nil
  CliSpec.workspace(ENVIRONMENT) do |directory|
    File.write("login.json", "old login")
    vault = FakeVault.new
    committing = Channel(Nil).new(1)
    vault.on_revoke = ->(_lease_id : String) { committing.send(nil); sleep 0.2.seconds }
    credential = FakeVault.credential({"current_lease_id" => "in-use", "deliver_to" => "#{directory}/login.json"}, created_at: Time.utc - 400.days)
    CliSpec.with_database(&.credentials.insert(credential))

    result = yield credential, committing

    result.try(&.code).should eq 0
    vault.revoked.should eq ["in-use"]
    CliSpec.with_database do |persist|
      persist.rotations.in_flight.should be_empty
      persist.credentials.find(credential.id).not_nil!.last_rotated_at.should_not be_nil
      events = persist.audit.range(1_i64, persist.audit.latest_seq).map(&.event_type)
      events.should contain "rotation.completed"
    end
  end
  result.not_nil!
end

private def handled?(signal : Signal) : Bool
  LibC.sigaction(signal, nil, out action)
  !action.sa_sigaction.pointer.null?
end

describe CRE::Cli::StopSignal do
  before_each do
    WebMock.reset
    CRE::Policy.clear_registry!
    CRE::Policy::REGISTRY << DaemonSpec.policy
  end

  after_each { CRE::Policy.clear_registry! }

  {"run", "watch"}.each do |command|
    {Signal::INT, Signal::TERM}.each do |signal|
      it "lets cre #{command} finish the rotation that is running when #{signal} arrives" do
        should_finish_a_rotation do |_credential, committing|
          CliSpec.run_until(signal, command) { committing.receive }
        end
      end
    end
  end

  {Signal::INT, Signal::TERM, Signal::HUP}.each do |signal|
    it "lets cre rotate finish when #{signal} arrives, and cre says so" do
      result = should_finish_a_rotation do |credential, committing|
        CliSpec.run_until(signal, "rotate", credential.id) { committing.receive }
      end
      result.output.should match /finishing the rotation first.*rotation completed/m
    end
  end

  it "ends cre tui-demo before its time is up" do
    CliSpec.run_until(Signal::INT, "tui-demo", "--seconds=60") { sleep DaemonSpec::TICK }.try(&.code).should eq 0
    CliSpec.run("tui-demo", "--seconds=0").code.should eq 0
  end

  it "is caught once, so that a second one ends the process at once" do
    notices = 0
    CRE::Cli::StopSignal.defer(-> { notices += 1; nil }) do
      handled?(Signal::TERM).should be_true
      Process.signal(Signal::TERM, Process.pid)
      DaemonSpec.wait_until { notices == 1 }
      {Signal::INT, Signal::TERM, Signal::HUP}.none? { |signal| handled?(signal) }.should be_true
    end
  end

  it "has its default effect again after the work that it had to wait for" do
    CRE::Cli::StopSignal.defer(-> { }) { "done" }.should eq "done"
    {Signal::INT, Signal::TERM, Signal::HUP}.none? { |signal| handled?(signal) }.should be_true
  end

  {% if IO::FileDescriptor.has_method?("exit_on_broken_pipe=") %}
    it "is the only thing that ends cre, also when nobody reads its output any more" do
      {STDOUT, STDERR}.each(&.exit_on_broken_pipe=(true))
      CRE::Cli::StopSignal.defer(-> { }) { {STDOUT, STDERR}.any?(&.exit_on_broken_pipe?) }.should be_false
    end
  {% end %}
end
