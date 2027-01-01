# ===================
# ©AngelaMos | 2026
# telegram_spec.cr
#
# Tests for the Telegram client and for the notices to the chats
#
# sent_about has the subscriber wait an hour before it sends, so everything that
# its block publishes goes out in one message when the subscriber stops.
#
# Tests:
#   The client sends a message, asks for updates and raises for an error
#   A notice begins with a word such as FAILED, without any symbol
#   Many notices share a message, urgent ones first, and the rest is counted
#   A notice that is too long is cut
#   A Telegram that is slow or silent holds up neither the bus nor the stop
#   A failed rotation is sent, a completed one is not
#
# Connects to:
#   telegram.cr, telegram_subscriber.cr - the code under test
#   fake_telegram.cr - collects the messages
# ===================

require "../../spec_helper"
require "webmock"
require "../../support/daemon"
require "../../support/fake_telegram"
require "../../../src/cre/notifiers/telegram"
require "../../../src/cre/notifiers/telegram_subscriber"
require "../../../src/cre/events/credential_events"

WebMock.allow_net_connect = false

describe CRE::Notifiers::Telegram do
  before_each { WebMock.reset }

  it "sends a message" do
    sent_body = nil
    WebMock.stub(:post, "https://api.telegram.org/botFAKE/sendMessage")
      .to_return { |req| sent_body = req.body.try(&.gets_to_end); HTTP::Client::Response.new(200, body: %({"ok":true})) }
    CRE::Notifiers::Telegram.new("FAKE").send_message(12345_i64, "hello world")
    sent_body.try(&.includes?("hello world")).should be_true
    sent_body.try(&.includes?(%("chat_id":12345))).should be_true
  end

  it "raises TelegramError on non-2xx" do
    WebMock.stub(:post, "https://api.telegram.org/botFAKE/sendMessage")
      .to_return(status: 401, body: %({"ok":false,"description":"Unauthorized"}))
    expect_raises(CRE::Notifiers::Telegram::TelegramError) do
      CRE::Notifiers::Telegram.new("FAKE").send_message(1_i64, "x")
    end
  end

  it "parses getUpdates with messages" do
    WebMock.stub(:post, "https://api.telegram.org/botFAKE/getUpdates")
      .to_return(body: <<-JSON)
        {
          "ok":true,
          "result":[{
            "update_id":42,
            "message":{
              "message_id":7,
              "chat":{"id":99},
              "text":"/status"
            }
          }]
        }
        JSON
    updates = CRE::Notifiers::Telegram.new("FAKE").get_updates
    updates.size.should eq 1
    updates[0].chat_id.should eq 99
    updates[0].text.should eq "/status"
  end

  it "says how long Telegram may hold back an answer without news, and from which update on" do
    asked = [] of JSON::Any
    WebMock.stub(:post, "https://api.telegram.org/botFAKE/getUpdates").to_return do |request|
      asked << JSON.parse(request.body.to_s)
      HTTP::Client::Response.new(200, body: %({"ok":true,"result":[]}))
    end

    CRE::Notifiers::Telegram.new("FAKE").get_updates
    CRE::Notifiers::Telegram.new("FAKE").get_updates(offset: 43_i64)

    seconds = CRE::Notifiers::Telegram::POLL_TIME.total_seconds.to_i
    asked.should eq [{"timeout" => seconds}, {"timeout" => seconds, "offset" => 43}]
  end
end

private def sent_about(& : CRE::Engine::EventBus ->) : Array(String)
  telegram = FakeTelegram.new
  bus = CRE::Engine::EventBus.new
  subscriber = CRE::Notifiers::TelegramSubscriber.new(bus, CRE::Notifiers::Telegram.new(FakeTelegram::TOKEN), [FakeTelegram::CHAT], pause: 1.hour)
  subscriber.start
  bus.run
  yield bus
  DaemonSpec.settle(bus)
  subscriber.stop
  telegram.sent
ensure
  bus.try(&.stop)
end

private def accounted_for(messages : Array(String)) : Int32
  messages.sum do |message|
    omitted = message[/^\.\.\. and (\d+) more notices/m, 1]?.try(&.to_i)
    omitted ? message.lines.size - 1 + omitted : message.lines.size
  end
end

private def warning(text : String = "due soon") : CRE::Events::AlertRaised
  CRE::Events::AlertRaised.new(CRE::Events::Severity::Warn, text)
end

describe CRE::Notifiers::TelegramSubscriber do
  before_each { WebMock.reset }

  it "mentions or at least counts every violation, however many credentials are overdue at once" do
    overdue = 300
    DaemonSpec.database do |persist|
      persist.db.exec("BEGIN")
      overdue.times { persist.credentials.insert(DaemonSpec.credential) }
      persist.db.exec("COMMIT")

      sent = sent_about { |bus| CRE::Policy::Evaluator.new(bus, persist, [DaemonSpec.policy(action: :notify_only)]).evaluate_all }

      sent.size.should eq 1
      sent.first.bytesize.should be <= CRE::Notifiers::Telegram::MESSAGE_LIMIT
      sent.first.lines.last.should contain "'cre check' lists every violation"
      accounted_for(sent).should eq overdue * 2
    end
  end

  it "starts a message with what is most urgent, so that nothing else can push it out" do
    sent = sent_about do |bus|
      1000.times { bus.publish warning }
      bus.publish CRE::Events::RotationFailed.new(UUID.random, UUID.random, "denied")
      bus.publish CRE::Events::AlertRaised.new(CRE::Events::Severity::Critical, "a secret may still be valid")
    end

    sent.first.lines.first.should contain "FAILED"
    sent.first.lines[1].should contain "a secret may still be valid"
    sent.first.bytesize.should be <= CRE::Notifiers::Telegram::MESSAGE_LIMIT
    accounted_for(sent).should eq 1002
  end

  it "cuts a notice that would not fit into a message" do
    counts_twice = "\u{10348}"
    sent = sent_about { |bus| bus.publish warning("credential '#{counts_twice * 5000}' is due") }
    sent.first.should contain "credential '#{counts_twice}"
    sent.first.to_utf16.size.should be <= CRE::Notifiers::Telegram::MESSAGE_LIMIT
  end

  it "loses nothing and holds nobody up while Telegram takes its time" do
    sent = [] of String
    answer = Channel(Nil).new
    WebMock.stub(:post, "#{FakeTelegram::API}/sendMessage").to_return do |request|
      sent << JSON.parse(request.body.to_s)["text"].as_s
      answer.receive?
      HTTP::Client::Response.new(200, body: %({"ok":true}))
    end
    bus = CRE::Engine::EventBus.new(block_send_timeout: 1.hour)
    subscriber = CRE::Notifiers::TelegramSubscriber.new(bus, CRE::Notifiers::Telegram.new(FakeTelegram::TOKEN), [FakeTelegram::CHAT], pause: 1.millisecond)
    subscriber.start
    bus.run

    bus.publish warning
    DaemonSpec.wait_until { sent.size == 1 }
    200.times { bus.publish warning }
    DaemonSpec.settle(bus)
    answer.close
    subscriber.stop

    accounted_for(sent).should eq 201
  ensure
    answer.try(&.close)
    bus.try(&.stop)
  end

  it "does not keep the daemon from stopping when Telegram never answers" do
    WebMock.stub(:post, "#{FakeTelegram::API}/sendMessage").to_return { |_request| sleep; HTTP::Client::Response.new(200) }
    bus = CRE::Engine::EventBus.new
    subscriber = CRE::Notifiers::TelegramSubscriber.new(bus, CRE::Notifiers::Telegram.new(FakeTelegram::TOKEN), [FakeTelegram::CHAT])
    subscriber.start
    bus.run
    bus.publish warning

    Time.measure { subscriber.stop(DaemonSpec::TICK) }.should be < 5.seconds
  ensure
    bus.try(&.stop)
  end

  it "fires Telegram message on RotationFailed" do
    sent = [] of String
    WebMock.stub(:post, "https://api.telegram.org/botFAKE/sendMessage").to_return do |req|
      body = req.body.try(&.gets_to_end) || ""
      sent << body
      HTTP::Client::Response.new(200, body: %({"ok":true}))
    end

    bus = CRE::Engine::EventBus.new
    sub = CRE::Notifiers::TelegramSubscriber.new(
      bus, CRE::Notifiers::Telegram.new("FAKE"), [12345_i64], pause: 1.millisecond)
    sub.start
    bus.run

    bus.publish CRE::Events::RotationFailed.new(UUID.random, UUID.random, "boom")
    DaemonSpec.wait_until { !sent.empty? }

    sent.size.should eq 1
    sent[0].should contain "FAILED"
  ensure
    bus.try(&.stop)
    sub.try(&.stop)
  end

  it "says nothing about a rotation that has completed" do
    sent_about { |bus| bus.publish CRE::Events::RotationCompleted.new(UUID.random, UUID.random) }.should be_empty
  end

  it "begins every notice with a plain word for what it is" do
    sent = sent_about do |bus|
      bus.publish CRE::Events::RotationFailed.new(UUID.random, UUID.random, "denied")
      bus.publish CRE::Events::PolicyViolation.new(UUID.random, "monthly", "too old")
      CRE::Events::Severity.values.each { |severity| bus.publish CRE::Events::AlertRaised.new(severity, "text") }
    end

    sent.first.lines.map(&.partition(':').first).sort!.should eq ["CRITICAL", "FAILED", "INFO", "VIOLATION", "WARN"]
    sent.first.ascii_only?.should be_true
  end
end
