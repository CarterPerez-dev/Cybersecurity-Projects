# ===================
# ©AngelaMos | 2026
# telegram_bot_spec.cr
#
# Tests for the Telegram bot and its commands
#
# Chat 100 is a viewer and chat 200 an operator.
#
# Tests:
#   A viewer cannot use /rotate, and an unknown chat cannot use anything
#   /rotate schedules a rotation, or says why the credential is not rotated
#   /history and /alerts give the last ten entries, whatever came in between
#   Commands for other bots of a group are left alone
#   The help, the guide and the bot have the same commands
#   A command that fails gets an answer, and the next one is handled
#   An answer that Telegram refuses is logged, and the next one is sent
#
# Connects to:
#   telegram_bot.cr - the code under test
#   fake_telegram.cr - has the commands and the answers
# ===================

require "log/spec"
require "../../spec_helper"
require "webmock"
require "../../support/daemon"
require "../../support/fake_telegram"
require "../../support/fake_vault"
require "../../support/stub_rotator"
require "../../../src/cre/notifiers/telegram_bot"
require "../../../src/cre/persistence/sqlite/sqlite_persistence"

WebMock.allow_net_connect = false

private def fresh_setup
  persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
  persist.migrate!
  bus = CRE::Engine::EventBus.new
  bus.run
  worker = CRE::Engine::RotationWorker.new(bus, CRE::Engine::RotationOrchestrator.new(bus, persist), persist)
  worker.register(:env_file, StubRotator.new)
  bot = CRE::Notifiers::TelegramBot.new(
    bus: bus,
    telegram: CRE::Notifiers::Telegram.new(FakeTelegram::TOKEN),
    persistence: persist,
    worker: worker,
    viewer_chats: [FakeTelegram::CHAT],
    operator_chats: [200_i64],
  )
  {persist, bus, worker, bot}
end

describe CRE::Notifiers::TelegramBot do
  before_each { WebMock.reset }

  it "viewer can run /status" do
    persist, bus, _, bot = fresh_setup
    reply = bot.handle_command(100_i64, "/status")
    reply.should contain "live"
    reply.should contain "Credentials"
  ensure
    bus.try(&.stop)
    persist.try(&.close)
  end

  it "viewer cannot /rotate" do
    persist, bus, _, bot = fresh_setup
    reply = bot.handle_command(100_i64, "/rotate 00000000-0000-0000-0000-000000000000")
    reply.should contain "operator-only"
  ensure
    bus.try(&.stop)
    persist.try(&.close)
  end

  it "operator can /rotate; publishes RotationScheduled" do
    persist, bus, _, bot = fresh_setup
    events = bus.subscribe
    credential = DaemonSpec.credential
    persist.credentials.insert(credential)

    bot.handle_command(200_i64, "/rotate #{credential.id}").should contain "rotation scheduled"

    DaemonSpec.wait_for(CRE::Events::RotationScheduled, events).credential_id.should eq credential.id
  ensure
    bus.try(&.stop)
    persist.try(&.close)
  end

  it "/rotate says so, and schedules nothing, when the credential would not be rotated" do
    persist, bus, worker, bot = fresh_setup
    requests = bus.subscribe(&.is_a?(CRE::Events::RotationScheduled))
    undelivered = FakeVault.credential
    persist.credentials.insert(undelivered)

    bot.handle_command(200_i64, "/rotate #{UUID.random}").should eq "credential not found"
    bot.handle_command(200_i64, "/rotate #{undelivered.id}").should contain "no rotator"
    worker.register(:vault_dynamic, CRE::Rotators::VaultDynamicRotator.new(CRE::Vault::Client.new(addr: FakeVault::ADDRESS, token: "t")))
    bot.handle_command(200_i64, "/rotate #{undelivered.id}").should contain "deliver_to"
    worker.register(:vault_dynamic, StubRotator.new(can_rotate: false))
    bot.handle_command(200_i64, "/rotate #{undelivered.id}").should contain "tags"

    bus.stop
    requests.receive?.should be_nil
  ensure
    bus.try(&.stop)
    persist.try(&.close)
  end

  it "/rotate schedules nothing while an earlier rotation may still be running, and says until when" do
    persist, bus, _, bot = fresh_setup
    requests = bus.subscribe(&.is_a?(CRE::Events::RotationScheduled))
    credential, other = DaemonSpec.credential, DaemonSpec.credential
    [credential, other].each { |seeded| persist.credentials.insert(seeded) }
    started_at = Time.utc.at_beginning_of_second - 1.minute
    limit = started_at + CRE::Rotators::Rotator::TIME_LIMIT
    persist.rotations.insert(CRE::Persistence::RotationRecord.new(
      id: UUID.random, credential_id: credential.id, rotator_kind: :env_file, state: :applying,
      started_at: started_at, completed_at: nil, failure_reason: nil,
    ))

    refused = bot.handle_command(200_i64, "/rotate #{credential.id}")
    unaffected = bot.handle_command(200_i64, "/rotate #{other.id}")
    persist.db.exec("UPDATE rotations SET started_at = ?", (Time.utc - 1.hour).to_rfc3339)
    accepted = bot.handle_command(200_i64, "/rotate #{credential.id}")

    refused.should eq "not rotated: credential #{credential.id} is already being rotated, since #{started_at.to_rfc3339}; if that rotation was cut off, the next one can start at #{limit.to_rfc3339}"
    unaffected.should eq "rotation scheduled for #{other.id}"
    accepted.should eq "rotation scheduled for #{credential.id}"
    scheduled = Array.new(2) { requests.receive.as(CRE::Events::RotationScheduled).credential_id }
    scheduled.should eq [other.id, credential.id]
    bus.stop
    requests.receive?.should be_nil
  ensure
    bus.try(&.stop)
    persist.try(&.close)
  end

  it "/rotate leaves the operator's chat in the audit log" do
    persist, bus, worker, bot = fresh_setup
    credential = DaemonSpec.credential
    persist.credentials.insert(credential)
    audit = CRE::Engine::Subscribers::AuditSubscriber.new(bus, CRE::Audit::AuditLog.new(persist, Bytes.new(32, 1_u8)), persist.rotations)
    audit.start
    worker.start

    bot.handle_command(200_i64, "/rotate #{credential.id}")
    DaemonSpec.wait_until { persist.audit.newest.try(&.event_type) == "rotation.completed" }

    entries = persist.audit.range(1_i64, persist.audit.latest_seq)
    entries.map(&.actor).uniq!.should eq ["telegram:200"]
  ensure
    worker.try { |running| DaemonSpec.stop(running) }
    audit.try(&.stop)
    bus.try(&.stop)
    persist.try(&.close)
  end

  it "/history finds a credential's events behind newer ones of other credentials" do
    persist, bus, _, bot = fresh_setup
    credential = DaemonSpec.credential
    persist.credentials.insert(credential)
    log = CRE::Audit::AuditLog.new(persist, Bytes.new(32, 1_u8))
    12.times { |i| log.append("event.#{i + 1}", "system", credential.id, {"k" => "v"}) }
    10.times { log.append("rotation.completed", "system", UUID.random, {"k" => "v"}) }

    reply = bot.handle_command(100_i64, "/history #{credential.id}")

    reply.lines.skip(1).map(&.split.last).should eq (3..12).map { |i| "event.#{i}" }
  ensure
    bus.try(&.stop)
    persist.try(&.close)
  end

  it "/alerts lists the last alerts of the audit log, short enough for one message" do
    persist, bus, _, bot = fresh_setup
    bot.handle_command(100_i64, "/alerts").should eq "no alerts in the audit log"
    log = CRE::Audit::AuditLog.new(persist, Bytes.new(32, 1_u8))
    12.times do |i|
      log.append("alert.raised", "system", nil, {"severity" => "Critical", "message" => "alert #{i + 1} #{"x" * 5000}"})
      log.append("rotation.completed", "system", UUID.random, {"k" => "v"})
    end

    reply = bot.handle_command(100_i64, "/alerts")

    reply.scan(/Critical: (alert \d+) /).map(&.[1]).should eq (3..12).map { |i| "alert #{i}" }
    reply.size.should be <= 4096
  ensure
    bus.try(&.stop)
    persist.try(&.close)
  end

  it "takes a command with its own name behind it, which is how Telegram sends one in a group" do
    persist, bus, _, bot = fresh_setup
    credential = DaemonSpec.credential
    persist.credentials.insert(credential)

    bot.handle_command(100_i64, "/status@cre_bot").should contain "Credentials: 1"
    bot.handle_command(200_i64, "/rotate@cre_bot #{credential.id}").should contain "rotation scheduled"
    bot.handle_command(200_i64, "/rotate@cre_bot").should contain "usage"
  ensure
    bus.try(&.stop)
    persist.try(&.close)
  end

  it "leaves commands for other bots of the group alone" do
    persist, bus, _, bot = fresh_setup
    telegram = FakeTelegram.new("/status@other_bot", "/queue@Cre_Bot", "/status@cre_bot_2", "/help")

    bot.poll_once

    telegram.sent.size.should eq 2
    telegram.sent[0].should eq "queue empty"
    telegram.sent[1].should contain "Available commands"
  ensure
    bus.try(&.stop)
    persist.try(&.close)
  end

  it "loses no command when Telegram does not tell it its name at first" do
    persist, bus, _, bot = fresh_setup
    WebMock.stub(:post, "#{FakeTelegram::API}/getMe").to_return(status: 401)
    expect_raises(CRE::Notifiers::Telegram::TelegramError, "getMe") { bot.poll_once }

    WebMock.reset
    telegram = FakeTelegram.new("/queue")
    bot.poll_once

    telegram.sent.should eq ["queue empty"]
  ensure
    bus.try(&.stop)
    persist.try(&.close)
  end

  it "knows the commands that its help and the configuration guide list" do
    persist, bus, _, bot = fresh_setup
    listed = bot.handle_command(200_i64, "/help").scan(/^\s+\/(\w+)/m).map(&.[1])
    documented = File.read("CONFIGURATION.md").scan(/^\| `\/(\w+)/m).map(&.[1])

    documented.sort.should eq (listed + ["help"]).sort!
    documented.each { |command| bot.handle_command(200_i64, "/#{command}").should_not contain "unknown command" }
  ensure
    bus.try(&.stop)
    persist.try(&.close)
  end

  it "unauthorized chat is blocked" do
    persist, bus, _, bot = fresh_setup
    bot.handle_command(999_i64, "/status").should eq "unauthorized"
  ensure
    bus.try(&.stop)
    persist.try(&.close)
  end

  it "/help lists commands" do
    persist, bus, _, bot = fresh_setup
    reply = bot.handle_command(100_i64, "/help")
    reply.should contain "/status"
    reply.should contain "/rotate"
  ensure
    bus.try(&.stop)
    persist.try(&.close)
  end

  it "logs an answer that it cannot send, and still handles the next command" do
    persist, bus, _, bot = fresh_setup
    telegram = FakeTelegram.new("/status", "/queue")
    telegram.refusals = 1

    logged = Log.capture("cre.telegram_bot") { bot.poll_once }

    logged.check(:warn, "telegram answer to /status failed for chat=#{FakeTelegram::CHAT}")
    logged.entry.exception.to_s.should contain "bot was blocked"
    telegram.sent.should eq ["queue empty"]
  ensure
    bus.try(&.stop)
    persist.try(&.close)
  end

  it "answers a command that hits a database error and still handles the next one" do
    persist, bus, _, bot = fresh_setup
    telegram = FakeTelegram.new("/status", "/help")
    persist.db.exec("DROP TABLE rotations")

    bot.poll_once

    telegram.sent.size.should eq 2
    telegram.sent[0].should contain "/status failed"
    telegram.sent[1].should contain "Available commands"
  ensure
    bus.try(&.stop)
    persist.try(&.close)
  end
end
