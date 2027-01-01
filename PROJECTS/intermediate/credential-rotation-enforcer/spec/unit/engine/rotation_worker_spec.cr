# ===================
# ©AngelaMos | 2026
# rotation_worker_spec.cr
#
# Tests for which requests turn into a rotation, and when
#
# In during_a_rotation the bus waits an hour for a subscriber whose buffer is
# full. After the usual 5 seconds it would drop the event, and nobody would see
# that the worker does not take its requests.
#
# Tests:
#   Without a rotator, the right tags or a deliver_to file nothing is rotated
#   A rotation of another process is left alone, one cut off by a crash is not
#   One that was cut off is reported once, whether its credential is due or not
#   If nobody can look for those, the requests still turn into rotations
#   The log names the credential of a rotation that cannot begin
#   A failed one is not tried on every tick, but a person's request always is
#   While one runs the bus never waits, and each credential is rotated once
#   stop waits for the rotation that is running and starts no other
#
# Connects to:
#   rotation_worker.cr - the code under test
#   daemon.cr (support) - runs it with an evaluator and a tick of 50 ms
#   stub_rotator.cr, fake_vault.cr - rotate without a file and without a server
# ===================

require "log/spec"
require "../../spec_helper"
require "../../support/daemon"
require "../../support/fake_vault"
require "../../support/stub_rotator"
require "../../../src/cre/crypto/envelope"
require "../../../src/cre/crypto/kek"
require "../../../src/cre/engine/event_bus"
require "../../../src/cre/engine/rotation_worker"
require "../../../src/cre/engine/rotation_orchestrator"
require "../../../src/cre/persistence/sqlite/sqlite_persistence"
require "../../../src/cre/rotators/env_file"
require "../../../src/cre/rotators/vault_dynamic"

WebMock.allow_net_connect = false

private alias Worker = CRE::Engine::RotationWorker
private alias Database = CRE::Persistence::Sqlite::SqlitePersistence

private def in_flight_since(credential : CRE::Domain::Credential, started_at : Time) : CRE::Persistence::RotationRecord
  CRE::Persistence::RotationRecord.new(
    id: UUID.random, credential_id: credential.id, rotator_kind: :env_file, state: :verifying,
    started_at: started_at, completed_at: nil, failure_reason: nil,
  )
end

private def states(persist) : Array(String)
  persist.db.query_all("SELECT state FROM rotations ORDER BY started_at", as: String)
end

private def entries_about(rotation : CRE::Persistence::RotationRecord, persist) : Array(String)
  entries = persist.audit.range(1_i64, persist.audit.latest_seq)
  entries.select(&.payload.includes?(rotation.id.to_s)).map(&.event_type)
end

private class GatedRotator < StubRotator
  getter gate = ::Channel(Nil).new

  def generate(c : CRE::Domain::Credential) : CRE::Domain::NewSecret
    secret = super
    @gate.receive?
    secret
  end
end

private def with_worker(persist : Database, envelope : CRE::Crypto::Envelope? = nil, & : CRE::Engine::EventBus, Worker ->) : Nil
  bus = CRE::Engine::EventBus.new(block_send_timeout: 1.hour)
  worker = Worker.new(bus, CRE::Engine::RotationOrchestrator.new(bus, persist, envelope), persist)
  worker.start
  bus.run
  yield bus, worker
ensure
  worker.try { |running| DaemonSpec.stop(running) }
  bus.try(&.stop)
end

private def during_a_rotation(others = [] of CRE::Domain::Credential, & : CRE::Engine::EventBus, Worker, GatedRotator, Database ->) : Nil
  first = DaemonSpec.credential
  DaemonSpec.database(first) do |persist|
    others.each { |credential| persist.credentials.insert(credential) }
    with_worker(persist) do |bus, worker|
      rotator = GatedRotator.new
      worker.register(:env_file, rotator)
      bus.publish request(first, anchor: nil)
      DaemonSpec.wait_until { rotator.generated_for == [first.id] }
      yield bus, worker, rotator, persist
    ensure
      rotator.try(&.gate.close)
    end
  end
end

private def request(credential : CRE::Domain::Credential, anchor : Time? = credential.rotation_anchor) : CRE::Events::RotationScheduled
  CRE::Events::RotationScheduled.new(credential.id, "env_file", anchor: anchor)
end

private def log_about(event : CRE::Events::Event, bus : CRE::Engine::EventBus) : String
  Log.capture("cre.rotation_worker", :warn) do |logged|
    bus.publish event
    DaemonSpec.wait_until { !logged.@entries.empty? }
    return logged.@entries.first.message
  end
  raise "unreachable"
end

private def wait_until_queued(credential : CRE::Domain::Credential, worker : Worker) : Nil
  DaemonSpec.wait_until { worker.@waiting.has_key?(credential.id) }
end

describe CRE::Engine::RotationWorker do
  it "dispatches RotationScheduled to the registered rotator" do
    credential = DaemonSpec.credential
    DaemonSpec.database(credential) do |persist|
      with_worker(persist) do |bus, worker|
        rotator = StubRotator.new
        worker.register(:env_file, rotator)

        bus.publish request(credential)

        DaemonSpec.wait_until { states(persist) == ["Completed"] }
        rotator.generated_for.should eq [credential.id]
      end
    end
  end

  it "skips when no rotator is registered for the credential's kind" do
    credential = DaemonSpec.credential
    DaemonSpec.database(credential) do |persist|
      with_worker(persist) do |bus|
        log_about(request(credential), bus).should contain "no rotator is configured for EnvFile"

        states(persist).should be_empty
      end
    end
  end

  it "rotates a login that only cre would hold once deliver_to says who gets it" do
    WebMock.reset
    vault = FakeVault.new
    target = File.tempfile("cre_worker_", &.<<("old login"))
    ENV["TEST_KEK_WORKER"] = "0" * 64
    envelope = CRE::Crypto::Envelope.new(CRE::Crypto::Kek::EnvKek.new("TEST_KEK_WORKER", version: 1))
    undelivered = FakeVault.credential({"current_lease_id" => "in-use"})
    DaemonSpec.database(undelivered) do |persist|
      with_worker(persist, envelope) do |bus, worker|
        worker.register(:vault_dynamic, CRE::Rotators::VaultDynamicRotator.new(CRE::Vault::Client.new(addr: FakeVault::ADDRESS, token: "t")))

        log_about(request(undelivered, anchor: nil), bus).should contain "deliver_to"
        vault.issued.should be_empty
        vault.revoked.should be_empty

        persist.db.exec("UPDATE credentials SET tags = ?", undelivered.tags.merge({"deliver_to" => target.path}).to_json)
        bus.publish request(undelivered, anchor: nil)
        DaemonSpec.wait_until { vault.revoked == ["in-use"] }
        File.read(target.path).should contain "v-app-1"
      end
    end
  ensure
    ENV.delete("TEST_KEK_WORKER")
    target.try(&.delete)
  end

  it "skips when rotator.can_rotate? returns false" do
    credential = DaemonSpec.credential
    DaemonSpec.database(credential) do |persist|
      with_worker(persist) do |bus, worker|
        rotator = StubRotator.new(can_rotate: false)
        worker.register(:env_file, rotator)

        log_about(request(credential), bus).should contain "declined"

        rotator.generate_count.should eq 0
      end
    end
  end

  it "ignores events that aren't RotationScheduled" do
    credential, requested = DaemonSpec.credential, DaemonSpec.credential
    DaemonSpec.database(credential, requested) do |persist|
      with_worker(persist) do |bus, worker|
        rotator = StubRotator.new
        worker.register(:env_file, rotator)

        bus.publish CRE::Events::RotationCompleted.new(credential.id, UUID.random)
        bus.publish request(requested)

        DaemonSpec.wait_until { rotator.generated_for == [requested.id] }
      end
    end
  end

  it "leaves a credential alone while another process is rotating it" do
    credential = DaemonSpec.credential
    DaemonSpec.database(credential) do |persist|
      persist.rotations.insert(in_flight_since(credential, Time.utc - 1.minute))
      rotator = StubRotator.new

      Log.capture("cre.rotation_worker") do |logged|
        DaemonSpec.run(persist, [DaemonSpec.policy], rotator) do
          DaemonSpec.wait_until { logged.@entries.count(&.message.ends_with?("skipping")) >= 3 }
        end
      end

      rotator.generate_count.should eq 0
      states(persist).should eq ["Verifying"]
    end
  end

  it "rotates a credential again whose rotation was cut off by a crash" do
    credential = DaemonSpec.credential
    DaemonSpec.database(credential) do |persist|
      interrupted = in_flight_since(credential, Time.utc - 2.days)
      persist.rotations.insert(interrupted)
      rotator = StubRotator.new

      DaemonSpec.run(persist, [DaemonSpec.policy], rotator) do
        DaemonSpec.wait_until { rotator.generate_count == 1 }
      end

      states(persist).should eq ["Inconsistent", "Completed"]
      entries_about(interrupted, persist).should eq ["alert.raised", "rotation.failed"]
    end
  end

  it "reports a rotation that was cut off once, even if its credential is not due and there is no rotator for it" do
    credential = DaemonSpec.credential(age: 1.day)
    DaemonSpec.database(credential) do |persist|
      interrupted = in_flight_since(credential, Time.utc - 1.hour)
      persist.rotations.insert(interrupted)

      DaemonSpec.run(persist, [DaemonSpec.policy]) do |bus|
        DaemonSpec.wait_until { states(persist) == ["Inconsistent"] }
        DaemonSpec.pass_ticks(bus, 3)
      end

      states(persist).should eq ["Inconsistent"]
      entries_about(interrupted, persist).should eq ["alert.raised", "rotation.failed"]
    end
  end

  it "says nothing about a rotation that may still be running" do
    credential = DaemonSpec.credential(age: 1.day)
    DaemonSpec.database(credential) do |persist|
      persist.rotations.insert(in_flight_since(credential, Time.utc - CRE::Rotators::Rotator::TIME_LIMIT + 5.minutes))

      DaemonSpec.run(persist, [DaemonSpec.policy]) { |bus| DaemonSpec.pass_ticks(bus, 3) }

      states(persist).should eq ["Verifying"]
      persist.audit.count.should eq 0
    end
  end

  it "tries again on the next tick when it could not close a rotation that was cut off" do
    credential = DaemonSpec.credential(age: 1.day)
    DaemonSpec.database(credential) do |persist|
      persist.rotations.insert(in_flight_since(credential, Time.utc - 1.hour))
      persist.db.exec("CREATE TRIGGER disk_full BEFORE UPDATE ON rotations BEGIN SELECT RAISE(ABORT, 'disk full'); END")

      Log.capture("cre.rotator") do |logged|
        DaemonSpec.run(persist, [DaemonSpec.policy]) do
          DaemonSpec.wait_until { logged.@entries.any?(&.message.includes?("the next tick tries again")) }
          persist.db.exec("DROP TRIGGER disk_full")
          DaemonSpec.wait_until { states(persist) == ["Inconsistent"] }
        end
      end
    end
  end

  it "goes on with its requests when it cannot look for rotations that were cut off" do
    credential = DaemonSpec.credential
    DaemonSpec.database(credential) do |persist|
      with_worker(persist) do |bus, worker|
        rotator = StubRotator.new
        worker.register(:env_file, rotator)
        persist.db.exec("ALTER TABLE rotations RENAME TO hidden")

        log_about(CRE::Events::SchedulerTick.new, bus).should contain "cannot look for rotations that were cut off"

        persist.db.exec("ALTER TABLE hidden RENAME TO rotations")
        bus.publish request(credential)
        DaemonSpec.wait_until { rotator.generated_for == [credential.id] }
      end
    end
  end

  it "names the credential whose rotation cannot even begin" do
    credential = DaemonSpec.credential
    DaemonSpec.database(credential) do |persist|
      with_worker(persist) do |bus, worker|
        rotator = StubRotator.new
        worker.register(:env_file, rotator)
        persist.db.exec("CREATE TRIGGER disk_full BEFORE INSERT ON rotations BEGIN SELECT RAISE(ABORT, 'disk full'); END")

        log_about(request(credential), bus).should contain credential.id.to_s

        rotator.generate_count.should eq 0
      end
    end
  end

  it "rotates each credential once when the queue is longer than a tick" do
    credentials = {DaemonSpec.credential, DaemonSpec.credential, DaemonSpec.credential, DaemonSpec.credential}
    DaemonSpec.database(*credentials) do |persist|
      rotator = StubRotator.new(duration: DaemonSpec::TICK)

      DaemonSpec.run(persist, [DaemonSpec.policy], rotator) do |bus|
        DaemonSpec.wait_until { rotator.generate_count >= credentials.size }
        DaemonSpec.pass_ticks(bus, 6)
      end

      rotator.generated_for.tally.should eq credentials.to_h { |credential| {credential.id, 1} }
    end
  end

  it "does not try a rotation that failed again on every tick" do
    credential = DaemonSpec.credential
    DaemonSpec.database(credential) do |persist|
      rotator = StubRotator.new(verified: false)

      DaemonSpec.run(persist, [DaemonSpec.policy], rotator) do |bus|
        DaemonSpec.wait_until { rotator.generate_count == 1 }
        DaemonSpec.pass_ticks(bus, 6)
        rotator.generate_count.should eq 1

        bus.publish request(credential, anchor: nil)
        DaemonSpec.wait_until { rotator.generate_count == 2 }
      end
    end
  end

  it "finishes the rotation that is running before it stops" do
    credential = DaemonSpec.credential
    DaemonSpec.database(credential) do |persist|
      rotator = StubRotator.new(duration: DaemonSpec::TICK * 4)

      DaemonSpec.run(persist, [DaemonSpec.policy], rotator) do
        DaemonSpec.wait_until { rotator.generate_count == 1 }
      end

      states(persist).should eq ["Completed"]
      persist.audit.newest.not_nil!.event_type.should eq "rotation.completed"
    end
  end

  describe "while a rotation is running" do
    it "does not hold up the bus, whatever is published" do
      others = Array.new(100) { DaemonSpec.credential }
      during_a_rotation(others) do |bus, _worker, _rotator|
        behind_them = bus.subscribe(&.is_a?(CRE::Events::ShutdownRequested))
        others.each do |credential|
          bus.publish request(credential)
          bus.publish CRE::Events::RotationFailed.new(UUID.random, UUID.random, "unrelated")
        end
        bus.publish CRE::Events::ShutdownRequested.new

        DaemonSpec.wait_for(CRE::Events::ShutdownRequested, behind_them)
      end
    end

    it "takes any number of requests and rotates each credential once" do
      others = Array.new(100) { DaemonSpec.credential }
      during_a_rotation(others) do |bus, _worker, rotator, persist|
        3.times { others.each { |credential| bus.publish request(credential) } }
        rotator.gate.close

        DaemonSpec.wait_until { rotator.generate_count > others.size && persist.rotations.in_flight.empty? }
        rotator.generated_for.skip(1).should eq others.map(&.id)
      end
    end

    it "lets timers and signals through between two rotations, however many are waiting" do
      others = Array.new(100) { DaemonSpec.credential }
      during_a_rotation(others) do |bus, _worker, rotator|
        others.each { |credential| bus.publish request(credential) }
        rotated_by_then = nil
        spawn do
          sleep 1.millisecond
          rotated_by_then = rotator.generate_count
        end
        rotator.gate.close

        DaemonSpec.wait_until { !rotated_by_then.nil? }
        rotated_by_then.not_nil!.should be < others.size
      end
    end

    {"before" => 0, "behind" => 1}.each do |position, turn|
      it "keeps a person's request that comes #{position} an outdated one of a policy" do
        credential, last = DaemonSpec.credential, DaemonSpec.credential
        during_a_rotation([credential, last]) do |bus, worker, rotator|
          requests = [request(credential, anchor: nil), request(credential, anchor: Time.utc - 900.days)]
          requests.rotate(turn).each { |event| bus.publish event }
          bus.publish request(last)
          wait_until_queued(last, worker)
          rotator.gate.close

          DaemonSpec.wait_until { rotator.generated_for.last == last.id }
          rotator.generated_for.skip(1).should eq [credential.id, last.id]
        end
      end
    end

    it "starts none of the waiting rotations once it is told to stop" do
      credential = DaemonSpec.credential
      during_a_rotation([credential]) do |bus, worker, rotator, persist|
        bus.publish request(credential, anchor: nil)
        wait_until_queued(credential, worker)
        spawn do
          DaemonSpec.wait_until { !worker.@running }
          rotator.gate.close
        end

        DaemonSpec.stop(worker)

        rotator.generate_count.should eq 1
        states(persist).should eq ["Completed"]
      end
    end
  end

  it "warns and skips when credential is missing from persistence" do
    DaemonSpec.database do |persist|
      with_worker(persist) do |bus, worker|
        rotator = StubRotator.new
        worker.register(:env_file, rotator)
        gone = DaemonSpec.credential

        log_about(request(gone), bus).should contain "missing credential #{gone.id}"

        rotator.generate_count.should eq 0
      end
    end
  end

  it "rotator_for_kind returns nil for unregistered kinds" do
    DaemonSpec.database do |persist|
      with_worker(persist) do |_bus, worker|
        worker.register(:env_file, StubRotator.new)
        worker.rotator_for_kind(CRE::Domain::CredentialKind::EnvFile).should_not be_nil
        worker.rotator_for_kind(CRE::Domain::CredentialKind::AwsSecretsmgr).should be_nil
      end
    end
  end
end
