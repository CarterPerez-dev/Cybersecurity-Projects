# ===================
# ©AngelaMos | 2026
# channels_spec.cr
#
# Tests for notify_via, from the policy to Telegram and to the log
#
# reports_of runs the parts of the daemon on one overdue credential until the
# audit log has the last entry that is expected, and collects what both
# notifiers made of it. It publishes one more alert and leaves that one out.
# Once it is reported, so is everything from before. about_a_rotation_cut_off
# does that with a credential that is not due, so the policy itself is silent.
#
# Tests:
#   A policy that names one channel stays out of the other
#   That goes for the rotations that the policy starts, too, even after a crash
#   A policy that names none is reported on both, and so is a rotation by hand
#
# Connects to:
#   telegram_subscriber.cr, log_notifier.cr - the notifiers under test
#   daemon.cr (support) - runs the policy
#   stub_rotator.cr - gives a rotation that fails at verify
# ===================

require "log/spec"
require "webmock"
require "../../spec_helper"
require "../../support/daemon"
require "../../support/stub_rotator"
require "../../../src/cre/notifiers/log_notifier"
require "../../../src/cre/notifiers/telegram"
require "../../../src/cre/notifiers/telegram_subscriber"

WebMock.allow_net_connect = false

private LAST_ONE = "nothing is left to report"

private record Reports, telegram : Array(String), log : Log::EntriesChecker

private def reports_of(policy : CRE::Policy::Policy, rotator : CRE::Rotators::Rotator? = nil) : Reports
  reports_of(policy, DaemonSpec.credential, rotator ? "rotation.failed" : "alert.raised", rotator) { }
end

private def about_a_rotation_cut_off(policy : CRE::Policy::Policy, channels : Array(CRE::Policy::Channel)) : Reports
  credential = DaemonSpec.credential(age: 1.day)
  reports_of(policy, credential, "rotation.failed") do |persist|
    persist.rotations.insert(CRE::Persistence::RotationRecord.new(
      id: UUID.random, credential_id: credential.id, rotator_kind: :env_file, state: :verifying,
      started_at: Time.utc - 1.hour, completed_at: nil, failure_reason: nil, channels: channels,
    ))
  end
end

private def reports_of(policy : CRE::Policy::Policy, credential : CRE::Domain::Credential, last_entry : String, rotator : CRE::Rotators::Rotator? = nil, & : CRE::Persistence::Persistence ->) : Reports
  WebMock.reset
  sent = [] of String
  WebMock.stub(:post, "https://api.telegram.org/botFAKE/sendMessage").to_return do |request|
    sent << JSON.parse(request.body.to_s)["text"].as_s
    HTTP::Client::Response.new(200, body: %({"ok":true}))
  end
  logged = Log.capture("cre.notifier") do |entries|
    DaemonSpec.database(credential) do |persist|
      yield persist
      DaemonSpec.run(persist, [policy], rotator) do |bus|
        telegram = CRE::Notifiers::TelegramSubscriber.new(bus, CRE::Notifiers::Telegram.new("FAKE"), [1_i64])
        telegram.start
        CRE::Notifiers::LogNotifier.new(bus).start
        DaemonSpec.wait_until { persist.audit.newest.try(&.event_type) == last_entry }
        bus.publish CRE::Events::AlertRaised.new(:info, LAST_ONE)
        DaemonSpec.wait_until { entries.@entries.last?.try(&.data[:text]?) == LAST_ONE }
        entries.@entries.pop
        telegram.stop
      end
    end
  end
  Reports.new(sent.flat_map(&.lines).reject(&.includes?(LAST_ONE)), logged)
ensure
  WebMock.reset
end

describe "notify_via" do
  it "keeps a policy that names only the log away from Telegram" do
    policy = DaemonSpec.policy(action: :notify_only, &.notify_via(:structured_log))
    reports = reports_of(policy)

    reports.telegram.should be_empty
    reports.log.check(:warn, "policy violation")
    reports.log.check(:warn, "alert")
  end

  it "applies to the rotations that the policy starts, too" do
    policy = DaemonSpec.policy(&.notify_via(:structured_log))
    reports = reports_of(policy, StubRotator.new(verified: false))

    reports.telegram.should be_empty
    reports.log.check(:warn, "policy violation")
    reports.log.check(:error, "rotation failed")
  end

  it "applies to them even after a crash, when another process has to report how one ended" do
    policy = DaemonSpec.policy(&.notify_via(:structured_log))
    reports = about_a_rotation_cut_off(policy, policy.notify_channels)

    reports.telegram.should be_empty
    reports.log.check(:error, "alert")
    reports.log.check(:error, "rotation failed")
  end

  it "does not apply to a rotation by hand that was cut off" do
    reports = about_a_rotation_cut_off(DaemonSpec.policy(&.notify_via(:structured_log)), [] of CRE::Policy::Channel)

    reports.telegram.size.should eq 2
    reports.log.check(:error, "alert")
    reports.log.check(:error, "rotation failed")
  end

  it "keeps a policy that names only Telegram out of the structured log" do
    policy = DaemonSpec.policy(&.notify_via(:telegram))
    reports = reports_of(policy, StubRotator.new(verified: false))

    reports.telegram.size.should eq 2
    reports.log.empty
  end

  it "reports everywhere when a policy names no channel" do
    reports = reports_of(DaemonSpec.policy, StubRotator.new(verified: false))

    reports.telegram.size.should eq 2
    reports.log.check(:warn, "policy violation")
    reports.log.check(:error, "rotation failed")
  end
end
