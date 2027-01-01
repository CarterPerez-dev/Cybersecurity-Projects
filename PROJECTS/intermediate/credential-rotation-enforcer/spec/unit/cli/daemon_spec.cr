# ===================
# ©AngelaMos | 2026
# daemon_spec.cr
#
# Tests for the daemon, most of them through 'cre run' and 'cre watch'
#
# Tests:
#   Telegram hears of a violation and gets its answers, with both commands
#   The first lines say what is switched on
#   Both commands end with 2 when the audit log has lost an entry
#   stop returns with a stuck audit log, and the new secret is withdrawn
#   'cre watch' logs to a file, or ends before it touches the database
#
# Connects to:
#   daemon.cr (src) - the code under test
#   run.cr, watch.cr - start it
#   cli.cr, daemon.cr (support) - run a command, and make a policy for it
#   fake_telegram.cr, fake_vault.cr - answer the requests
#   stuck_audit_repo.cr - stands for a database that has stopped answering
# ===================

require "log/spec"
require "../../spec_helper"
require "../../support/cli"
require "../../support/daemon"
require "../../support/fake_telegram"
require "../../support/fake_vault"
require "../../support/stuck_audit_repo"

WebMock.allow_net_connect = false

private KEYED    = {"CRE_KEK_HEX" => CliSpec::KEK_HEX, "CRE_HMAC_KEY_HEX" => CliSpec::HMAC_KEY_HEX}
private TELEGRAM = {"TELEGRAM_TOKEN" => FakeTelegram::TOKEN, "TELEGRAM_VIEWER_CHATS" => FakeTelegram::CHAT.to_s}
private LOG_FILE = "cre-watch.log"

private def logged?(text : String, file : String = LOG_FILE) : Bool
  File.exists?(file) && File.read(file).includes?(text)
end

private def with_a_stuck_audit_log(credentials : Array(CRE::Domain::Credential), env = {} of String => String, & : CRE::Cli::Daemon ->) : Nil
  CliSpec.workspace(KEYED.merge(env)) do
    CliSpec.with_database do |persist|
      persist.db.exec("BEGIN")
      credentials.each { |credential| persist.credentials.insert(credential) }
      persist.db.exec("COMMIT")
    end
    daemon = CRE::Cli::Daemon.new(nil, 1.hour, IO::Memory.new, stop_limit: 1.second)
    persist = daemon.persistence.as(CRE::Persistence::Sqlite::SqlitePersistence)
    persist.audit = StuckAuditRepo.new(persist.db)
    yield daemon
  end
end

private def stop(daemon : CRE::Cli::Daemon) : Bool
  stopped = Channel(Bool).new(1)
  spawn { stopped.send(daemon.stop) }
  select
  when audited = stopped.receive then audited
  when timeout(20.seconds) then fail "still running"
  end
end

private def recorded?(event_type : String) : Bool
  CliSpec.with_database { |persist| return !persist.audit.of_type(event_type, 1).empty? }
  false
end

private def rotated? : Bool
  CliSpec.with_database { |persist| return persist.rotations.completed_since(Time.utc - 1.hour) > 0 }
  false
end

describe "the daemon" do
  before_each do
    WebMock.reset
    CRE::Policy.clear_registry!
    CRE::Policy::REGISTRY << DaemonSpec.policy("rotate-monthly")
  end

  after_each { CRE::Policy.clear_registry! }

  {"run", "watch"}.each do |command|
    it "tells Telegram about a violation and answers its commands under cre #{command}" do
      CliSpec.workspace(KEYED.merge(TELEGRAM)) do
        telegram = FakeTelegram.new("/queue")
        CliSpec.with_database(&.credentials.insert(DaemonSpec.credential))

        result = CliSpec.run_until(Signal::TERM, command) do
          DaemonSpec.wait_until { telegram.sent == ["queue empty"] && recorded?("policy.violation") }
        end

        telegram.sent.last.should contain "'rotate-monthly'"
        result.not_nil!.output.should contain "telegram: enabled"
      end
    end

    it "lists what is switched on, and what is not, when cre #{command} starts" do
      CliSpec.workspace(KEYED.merge({"CRE_SIGNING_KEY_HEX" => CliSpec::SIGNING_KEY_HEX, "CRE_KEK_VERSION" => "3"})) do
        result = CliSpec.run_until(Signal::TERM, command, "--interval=7") do |output|
          DaemonSpec.wait_until { output.to_s.includes?("telegram:") }
        end

        result.not_nil!.output.should contain <<-TEXT
          tick 7s, db sqlite:cre.db
          policies: rotate-monthly
          rotators: env_file
          envelope: AES-256-GCM (KEK v3)
          audit batches: every 300s
          telegram: (disabled)
          TEXT
      end
    end

    it "ends cre #{command} with 2 when the audit log has lost an entry, even if it may go on without one" do
      CliSpec.workspace(KEYED.merge({"CRE_AUDIT_FAILURE_MODE" => "warn"})) do
        File.write("app.env", "K=old\n")
        CliSpec.with_database do |persist|
          persist.credentials.insert(DaemonSpec.credential(tags: {"path" => "app.env", "key" => "K"}))
          persist.db.exec("CREATE TRIGGER disk_full BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'disk full'); END")
        end

        result = CliSpec.run_until(Signal::TERM, command) { DaemonSpec.wait_until { rotated? } }

        result.not_nil!.code.should eq 2
      end
    end
  end

  describe "whose audit log does not answer any more" do
    it "stops, even if more events are waiting than the bus holds" do
      with_a_stuck_audit_log(Array.new(700) { DaemonSpec.credential }) do |daemon|
        daemon.start
        DaemonSpec.wait_until { daemon.bus.full? }
        stop(daemon).should be_false
      end
    end

    it "lets a rotation that waits for room on the bus withdraw its secret" do
      more_than_the_bus_holds = 2000
      vault, bus_is_full = FakeVault.new, Channel(Nil).new(1)
      credential = FakeVault.credential({"current_lease_id" => "in-use", "deliver_to" => "login.json"}, created_at: Time.utc - 400.days)
      with_a_stuck_audit_log([credential], {"VAULT_ADDR" => FakeVault::ADDRESS, "VAULT_TOKEN" => "t"}) do |daemon|
        vault.on_issue = -> do
          more_than_the_bus_holds.times { spawn { daemon.bus.publish(CRE::Events::SchedulerTick.new) rescue nil } }
          DaemonSpec.wait_until { daemon.bus.full? }
          bus_is_full.send(nil)
          nil
        end
        vault.on_revoke = ->(_lease_id : String) { sleep DaemonSpec::TICK }
        daemon.start
        bus_is_full.receive

        stop(daemon).should be_false

        vault.revoked.should eq [vault.lease(1)]
        CliSpec.with_database(&.rotations.in_flight.should(be_empty))
      end
    end

    it "stops without its last batch, and loses no event if none is waiting" do
      with_a_stuck_audit_log([] of CRE::Domain::Credential, {"CRE_SIGNING_KEY_HEX" => CliSpec::SIGNING_KEY_HEX}) do |daemon|
        daemon.start
        DaemonSpec.wait_until { daemon.persistence.audit.as(StuckAuditRepo).waiting == 1 }
        stop(daemon).should be_true
      end
    end
  end

  it "writes the log of cre watch to a file, where it cannot spoil the screen" do
    CliSpec.workspace(KEYED) do
      CliSpec.with_database(&.credentials.insert(DaemonSpec.credential))

      result = CliSpec.run_until(Signal::TERM, "watch") { DaemonSpec.wait_until { logged?("is not rotated") } }

      logged?("registered rotator: env_file").should be_true
      logged?("policy violation").should be_true
      logged?("engine stopped").should be_true
      result.not_nil!.output.should contain LOG_FILE
      File.info(LOG_FILE).permissions.value.should eq 0o600
    end
  end

  it "puts the log of cre watch where --log says, behind what is there" do
    CliSpec.workspace(KEYED) do
      File.write("other.log", "from before\n")
      CliSpec.run_until(Signal::TERM, "watch", "--log=other.log") do
        DaemonSpec.wait_until { logged?("engine started", "other.log") }
      end

      File.read("other.log").should start_with "from before\n"
      File.exists?(LOG_FILE).should be_false
    end
  end

  it "stops before it touches the database when cre watch cannot write its log" do
    CliSpec.workspace(KEYED) do |directory|
      result = CliSpec.run_until(Signal::TERM, "watch", "--log=missing/cre.log") { }.not_nil!
      result.code.should eq 78
      result.errors.should contain "missing/cre.log"
      result.errors.should contain "--log"
      Dir.children(directory).should be_empty
    end
  end
end
