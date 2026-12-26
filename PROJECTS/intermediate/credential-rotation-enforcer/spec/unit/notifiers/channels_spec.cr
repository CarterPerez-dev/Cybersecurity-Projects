# ===================
# ©AngelaMos | 2026
# channels_spec.cr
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

private record Reports, telegram : Array(String), log : Log::EntriesChecker

private def reports_of(policy : CRE::Policy::Policy, rotator : CRE::Rotators::Rotator? = nil) : Reports
  WebMock.reset
  sent = [] of String
  WebMock.stub(:post, "https://api.telegram.org/botFAKE/sendMessage").to_return do |request|
    sent << JSON.parse(request.body.to_s)["text"].as_s
    HTTP::Client::Response.new(200, body: %({"ok":true}))
  end
  logged = Log.capture("cre.notifier") do
    DaemonSpec.database(DaemonSpec.credential) do |persist|
      DaemonSpec.run(persist, [policy], rotator) do |bus|
        telegram = CRE::Notifiers::TelegramSubscriber.new(bus, CRE::Notifiers::Telegram.new("FAKE"), [1_i64])
        telegram.start
        CRE::Notifiers::LogNotifier.new(bus).start
        DaemonSpec.wait_until { {"alert.raised", "rotation.failed"}.includes?(persist.audit.newest.try(&.event_type)) }
        sleep DaemonSpec::TICK
        telegram.stop
      end
    end
  end
  Reports.new(sent.flat_map(&.lines), logged)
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
