# ===================
# ©AngelaMos | 2026
# engine_spec.cr
#
# Tests for starting, draining and stopping the engine
#
# Tests:
#   An event that is published ends up in the audit log
#   Entries are written while another connection reads the log
#   drain waits until the log has caught up, and the engine goes on after it
#   It gives up on a stuck log and frees everybody who waits for room
#   stop says so when the log has lost an entry, even if it works again
#   An engine that could not start has nothing to wait for and can try again
#   Starting twice is an error
#
# Connects to:
#   engine.cr - the code under test
#   stuck_audit_repo.cr - an audit log that never answers
#   sqlite_persistence.cr - the database
# ===================

require "file_utils"
require "log/spec"
require "../../spec_helper"
require "../../support/daemon"
require "../../support/stuck_audit_repo"
require "../../../src/cre/engine/engine"
require "../../../src/cre/persistence/sqlite/sqlite_persistence"
require "../../../src/cre/events/credential_events"

private def with_database_file(& : CRE::Persistence::Sqlite::SqlitePersistence, String ->) : Nil
  directory = File.tempname("cre_engine_")
  Dir.mkdir(directory)
  path = File.join(directory, "cre.db")
  persist = CRE::Persistence::Sqlite::SqlitePersistence.new(path)
  persist.migrate!
  yield persist, path
ensure
  persist.try(&.close)
  FileUtils.rm_rf(directory) if directory
end

describe CRE::Engine::Engine do
  it "boots, accepts events, and shuts down cleanly" do
    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
    persist.migrate!

    engine = CRE::Engine::Engine.new(persist, Bytes.new(32, 0_u8))
    engine.start

    cred_id = UUID.random
    rot_id = UUID.random
    engine.bus.publish(CRE::Events::RotationCompleted.new(cred_id, rot_id))

    DaemonSpec.wait_until { persist.audit.latest_seq == 1 }
    engine.audit_log.verify_chain.should be_true

    engine.stop
  ensure
    persist.try(&.close)
  end

  it "writes audit events while another process is reading the log" do
    with_database_file do |persist, path|
      engine = CRE::Engine::Engine.new(persist, Bytes.new(32, 0_u8))
      engine.start
      engine.audit_log.append("e", "s", nil, {"k" => "v"})

      DB.connect("sqlite3:#{path}") do |reader|
        reader.exec("BEGIN")
        reader.query_one("SELECT count(*) FROM audit_events", as: Int64).should eq 1
        engine.audit_log.append("e", "s", nil, {"k" => "v"})
        reader.query_one("SELECT count(*) FROM audit_events", as: Int64).should eq 1
      end

      persist.audit.count.should eq 2
    ensure
      engine.try(&.stop)
    end
  end

  it "gives up on an audit log that does not answer, and lets go of everybody who waits for it" do
    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
    persist.migrate!
    persist.audit = StuckAuditRepo.new(persist.db)
    engine = CRE::Engine::Engine.new(persist, Bytes.new(32, 0_u8), drain_limit: 0.2.seconds)
    engine.start
    refused = 0
    more_than_the_bus_holds = 2000
    more_than_the_bus_holds.times do
      spawn do
        engine.bus.publish(CRE::Events::RotationCompleted.new(UUID.random, UUID.random))
      rescue CRE::Engine::EventBus::Closed
        refused += 1
      end
    end

    logged = Log.capture("cre.engine") do
      engine.drain.should be_false
      DaemonSpec.wait_until { refused > 0 }
      engine.stop.should be_false
    end

    logged.next(:error, /gave up on audit events/)
    logged.next(:info, "engine stopping")
    logged.next(:info, "engine stopped")
  ensure
    persist.try(&.close)
  end

  it "waits until the audit log has caught up, and goes on after that" do
    DaemonSpec.database do |persist|
      engine = CRE::Engine::Engine.new(persist, Bytes.new(32, 0_u8))
      engine.start
      publish = -> { engine.bus.publish(CRE::Events::RotationCompleted.new(UUID.random, UUID.random)) }

      3.times { publish.call }
      engine.drain.should be_true
      persist.audit.count.should eq 3
      publish.call
      engine.stop.should be_true
      persist.audit.count.should eq 4
    end
  end

  it "says when it stops that the audit log has lost an entry, even if the log has worked again since" do
    DaemonSpec.database do |persist|
      engine = CRE::Engine::Engine.new(persist, Bytes.new(32, 0_u8), :warn)
      engine.start
      publish = -> { engine.bus.publish(CRE::Events::RotationCompleted.new(UUID.random, UUID.random)) }

      persist.db.exec("CREATE TRIGGER disk_full BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'disk full'); END")
      publish.call
      engine.drain.should be_true
      persist.db.exec("DROP TRIGGER disk_full")
      publish.call

      engine.stop.should be_false
      persist.audit.of_type("rotation.completed", 2).size.should eq 1
    end
  end

  it "has nothing to wait for when the database has kept it from starting, and can start later" do
    with_database_file do |persist, _path|
      engine = CRE::Engine::Engine.new(persist, Bytes.new(32, 0_u8), drain_limit: 0.2.seconds)

      persist.db.exec("BEGIN")
      expect_raises(SQLite3::Exception, "within a transaction") { engine.start }
      engine.stop.should be_true

      persist.db.exec("COMMIT")
      engine.start
      engine.stop.should be_true
    end
  end

  it "raises if started twice" do
    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
    persist.migrate!
    engine = CRE::Engine::Engine.new(persist, Bytes.new(32, 0_u8))
    engine.start
    expect_raises(Exception, "already started") { engine.start }
    engine.stop
  ensure
    persist.try(&.close)
  end
end
