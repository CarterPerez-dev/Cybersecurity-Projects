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
#   A failed one is not tried on every tick, but a person's request always is
#   While one runs the bus never waits, and each credential is rotated once
#   stop waits for the rotation that is running and starts no other
#
# Connects to:
#   rotation_worker.cr - the code under test
#   daemon.cr (support) - runs it with an evaluator and a tick of 50 ms
#   stub_rotator.cr, fake_vault.cr - rotate without a file and without a server
# ===================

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

private def env_credential(path : String, key : String) : CRE::Domain::Credential
  CRE::Domain::Credential.new(
    id: UUID.random,
    external_id: "#{path}::#{key}",
    kind: CRE::Domain::CredentialKind::EnvFile,
    name: key,
    tags: {"path" => path, "key" => key} of String => String,
  )
end

private def setup_worker
  persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
  persist.migrate!
  bus = CRE::Engine::EventBus.new
  bus.run
  orchestrator = CRE::Engine::RotationOrchestrator.new(bus, persist)
  worker = CRE::Engine::RotationWorker.new(bus, orchestrator, persist)
  {persist, bus, worker}
end

private def in_flight_since(credential : CRE::Domain::Credential, started_at : Time) : CRE::Persistence::RotationRecord
  CRE::Persistence::RotationRecord.new(
    id: UUID.random, credential_id: credential.id, rotator_kind: :env_file, state: :verifying,
    started_at: started_at, completed_at: nil, failure_reason: nil,
  )
end

private def states(persist) : Array(String)
  persist.db.query_all("SELECT state FROM rotations ORDER BY started_at", as: String)
end

private class GatedRotator < StubRotator
  getter gate = ::Channel(Nil).new

  def generate(c : CRE::Domain::Credential) : CRE::Domain::NewSecret
    secret = super
    @gate.receive?
    secret
  end
end

private def during_a_rotation(others = [] of CRE::Domain::Credential, & : CRE::Engine::EventBus, CRE::Engine::RotationWorker, GatedRotator, CRE::Persistence::Sqlite::SqlitePersistence ->) : Nil
  first = DaemonSpec.credential
  DaemonSpec.database(first) do |persist|
    others.each { |credential| persist.credentials.insert(credential) }
    bus = CRE::Engine::EventBus.new(block_send_timeout: 1.hour)
    worker = CRE::Engine::RotationWorker.new(bus, CRE::Engine::RotationOrchestrator.new(bus, persist), persist)
    rotator = GatedRotator.new
    worker.register(:env_file, rotator)
    worker.start
    bus.run
    bus.publish CRE::Events::RotationScheduled.new(first.id, "manual")
    DaemonSpec.wait_until { rotator.generated_for == [first.id] }
    yield bus, worker, rotator, persist
  ensure
    rotator.try(&.gate.close)
    worker.try(&.stop)
    bus.try(&.stop)
  end
end

private def request(credential : CRE::Domain::Credential, anchor : Time? = credential.rotation_anchor) : CRE::Events::RotationScheduled
  CRE::Events::RotationScheduled.new(credential.id, "env_file", anchor: anchor)
end

describe CRE::Engine::RotationWorker do
  it "dispatches RotationScheduled to the registered rotator" do
    persist, bus, worker = setup_worker
    persist.credentials.insert(env_credential("/tmp/x.env", "K"))
    rotator = StubRotator.new
    worker.register(:env_file, rotator)
    worker.start

    cred = persist.credentials.all.first
    bus.publish CRE::Events::RotationScheduled.new(cred.id, "env_file")

    DaemonSpec.wait_until { rotator.generate_count == 1 }
  ensure
    worker.try(&.stop)
    bus.try(&.stop)
    persist.try(&.close)
  end

  it "skips when no rotator is registered for the credential's kind" do
    persist, bus, worker = setup_worker
    persist.credentials.insert(env_credential("/tmp/y.env", "K"))
    worker.start

    cred = persist.credentials.all.first
    bus.publish CRE::Events::RotationScheduled.new(cred.id, "env_file")
    sleep 0.1.seconds

    persist.rotations.in_flight.size.should eq 0
  ensure
    worker.try(&.stop)
    bus.try(&.stop)
    persist.try(&.close)
  end

  it "rotates a login that only cre would hold once deliver_to says who gets it" do
    WebMock.reset
    vault = FakeVault.new
    target = File.tempfile("cre_worker_", &.<<("old login"))
    ENV["TEST_KEK_WORKER"] = "0" * 64
    envelope = CRE::Crypto::Envelope.new(CRE::Crypto::Kek::EnvKek.new("TEST_KEK_WORKER", version: 1))
    persist, bus, _ = setup_worker
    worker = CRE::Engine::RotationWorker.new(bus, CRE::Engine::RotationOrchestrator.new(bus, persist, envelope), persist)
    worker.register(:vault_dynamic, CRE::Rotators::VaultDynamicRotator.new(CRE::Vault::Client.new(addr: FakeVault::ADDRESS, token: "t")))
    worker.start
    undelivered = FakeVault.credential({"current_lease_id" => "in-use"})
    persist.credentials.insert(undelivered)

    bus.publish CRE::Events::RotationScheduled.new(undelivered.id, "vault_dynamic")
    sleep 0.1.seconds
    vault.issued.should be_empty
    vault.revoked.should be_empty

    persist.db.exec("UPDATE credentials SET tags = ?", undelivered.tags.merge({"deliver_to" => target.path}).to_json)
    bus.publish CRE::Events::RotationScheduled.new(undelivered.id, "vault_dynamic")
    DaemonSpec.wait_until { vault.revoked == ["in-use"] }
    File.read(target.path).should contain "v-app-1"
  ensure
    ENV.delete("TEST_KEK_WORKER")
    target.try(&.delete)
    worker.try(&.stop)
    bus.try(&.stop)
    persist.try(&.close)
  end

  it "skips when rotator.can_rotate? returns false" do
    persist, bus, worker = setup_worker
    persist.credentials.insert(env_credential("/tmp/z.env", "K"))
    rotator = StubRotator.new(can_rotate: false)
    worker.register(:env_file, rotator)
    worker.start

    cred = persist.credentials.all.first
    bus.publish CRE::Events::RotationScheduled.new(cred.id, "env_file")

    DaemonSpec.wait_until { rotator.declined_credentials.includes?(cred.id) }
    rotator.generate_count.should eq 0
  ensure
    worker.try(&.stop)
    bus.try(&.stop)
    persist.try(&.close)
  end

  it "ignores events that aren't RotationScheduled" do
    persist, bus, worker = setup_worker
    persist.credentials.insert(env_credential("/tmp/w.env", "K"))
    rotator = StubRotator.new
    worker.register(:env_file, rotator)
    worker.start

    cred = persist.credentials.all.first
    bus.publish CRE::Events::RotationCompleted.new(cred.id, UUID.random)
    sleep 0.1.seconds

    rotator.generate_count.should eq 0
  ensure
    worker.try(&.stop)
    bus.try(&.stop)
    persist.try(&.close)
  end

  it "leaves a credential alone while another process is rotating it" do
    credential = DaemonSpec.credential
    DaemonSpec.database(credential) do |persist|
      persist.rotations.insert(in_flight_since(credential, Time.utc - 1.minute))
      rotator = StubRotator.new

      DaemonSpec.run(persist, [DaemonSpec.policy], rotator) { sleep DaemonSpec::TICK * 4 }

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
      about_it = persist.audit.range(1_i64, persist.audit.latest_seq).select(&.payload.includes?(interrupted.id.to_s))
      about_it.map(&.event_type).should eq ["rotation.failed", "alert.raised"]
    end
  end

  it "rotates each credential once when the queue is longer than a tick" do
    credentials = {DaemonSpec.credential, DaemonSpec.credential, DaemonSpec.credential, DaemonSpec.credential}
    DaemonSpec.database(*credentials) do |persist|
      rotator = StubRotator.new(duration: DaemonSpec::TICK)

      DaemonSpec.run(persist, [DaemonSpec.policy], rotator) do
        DaemonSpec.wait_until { rotator.generate_count >= credentials.size }
        sleep DaemonSpec::TICK * 6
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
        sleep DaemonSpec::TICK * 6
        rotator.generate_count.should eq 1

        bus.publish CRE::Events::RotationScheduled.new(credential.id, "manual")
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

        select
        when behind_them.receive
        when timeout(5.seconds)
          fail "the bus waits for the worker"
        end
      end
    end

    it "takes any number of requests and rotates each credential once" do
      others = Array.new(100) { DaemonSpec.credential }
      during_a_rotation(others) do |bus, _worker, rotator, persist|
        3.times { others.each { |credential| bus.publish request(credential) } }
        rotator.gate.close

        DaemonSpec.wait_until(30.seconds) { rotator.generate_count > others.size && persist.rotations.in_flight.empty? }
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

        DaemonSpec.wait_until(30.seconds) { !rotated_by_then.nil? }
        rotated_by_then.not_nil!.should be < others.size
      end
    end

    {"before" => 0, "behind" => 1}.each do |position, turn|
      it "keeps a person's request that comes #{position} an outdated one of a policy" do
        credential = DaemonSpec.credential
        during_a_rotation([credential]) do |bus, _worker, rotator|
          requests = [request(credential, anchor: nil), request(credential, anchor: Time.utc - 900.days)]
          requests.rotate(turn).each { |event| bus.publish event }
          sleep DaemonSpec::TICK
          rotator.gate.close

          DaemonSpec.wait_until { rotator.generated_for.last == credential.id }
        end
      end
    end

    it "starts none of the waiting rotations once it is told to stop" do
      credential = DaemonSpec.credential
      during_a_rotation([credential]) do |bus, worker, rotator, persist|
        bus.publish request(credential, anchor: nil)
        sleep DaemonSpec::TICK
        spawn { sleep DaemonSpec::TICK; rotator.gate.close }

        worker.stop

        rotator.generate_count.should eq 1
        states(persist).should eq ["Completed"]
      end
    end
  end

  it "warns and skips when credential is missing from persistence" do
    persist, bus, worker = setup_worker
    rotator = StubRotator.new
    worker.register(:env_file, rotator)
    worker.start

    bus.publish CRE::Events::RotationScheduled.new(UUID.random, "env_file")
    sleep 0.1.seconds

    rotator.generate_count.should eq 0
  ensure
    worker.try(&.stop)
    bus.try(&.stop)
    persist.try(&.close)
  end

  it "rotator_for_kind returns nil for unregistered kinds" do
    _, _, worker = setup_worker
    worker.register(:env_file, StubRotator.new)
    worker.rotator_for_kind(CRE::Domain::CredentialKind::EnvFile).should_not be_nil
    worker.rotator_for_kind(CRE::Domain::CredentialKind::AwsSecretsmgr).should be_nil
  end
end
