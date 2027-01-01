# ===================
# ©AngelaMos | 2026
# sqlite_persistence_spec.cr
#
# Tests for the SQLite database: opening, migrations and the four repos
#
# Tests:
#   Whatever a file is called, that very file is opened, to write and to read
#   busy_timeout is set, and synchronous is FULL
#   The switch to WAL waits for whoever is writing, but not for ever
#   A database that was opened to read refuses every change
#   while_in_flight does all of its block or nothing, for an open rotation only
#   No other process can end the rotation while that block runs
#   A migration step that fails part way is undone and can run again
#   One that another process applies at the same moment is not run twice
#   The seed statements in CONFIGURATION.md fit the rotators
#   Credentials, versions and audit entries come back as they were stored
#   Rows that cannot be read are kept apart from the others
#   A second rotation of a credential is refused while one is in flight
#   One that has ended stays as it is, and is listed until it is recorded
#   Its row keeps the channels that may report it
#
# Connects to:
#   sqlite_persistence.cr, migrations.cr, *_repo.cr (sqlite) - under test
#   seed_examples.cr - takes the statements from CONFIGURATION.md
#   daemon.cr (support) - has the limit for a switch that never gives up
# ===================

require "file_utils"
require "../../../spec_helper"
require "../../../support/daemon"
require "../../../support/seed_examples"
require "../../../../src/cre/persistence/sqlite/sqlite_persistence"

private alias Database = CRE::Persistence::Sqlite::SqlitePersistence

private def with_file(& : String ->) : Nil
  directory = File.tempname("cre_sqlite_")
  Dir.mkdir(directory)
  yield File.join(directory, "cre.db")
ensure
  FileUtils.rm_rf(directory) if directory
end

private def credential(name : String = "app") : CRE::Domain::Credential
  CRE::Domain::Credential.new(id: UUID.random, external_id: "x", kind: :env_file, name: name, tags: {} of String => String)
end

private def open_rotation(persist : Database) : CRE::Persistence::RotationRecord
  rotation = CRE::Persistence::RotationRecord.new(
    id: UUID.random, credential_id: UUID.random, rotator_kind: :env_file, state: :generating,
    started_at: Time.utc, completed_at: nil, failure_reason: nil,
  )
  persist.rotations.insert(rotation)
  rotation
end

describe CRE::Persistence::Sqlite::SqlitePersistence do
  it "opens the file it is given, to write and to read, whatever its name is" do
    {"plain.db", "a+b.db", "a b.db", "100%41.db", "a?b#c.db", "file:x.db"}.each do |name|
      with_file do |path|
        Dir.cd(File.dirname(path)) do
          {name, File.expand_path(name)}.each do |target|
            Database.new(target).tap(&.migrate!).close
            reader = Database.new(target, read_only: true)
            reader.migrated?.should be_true
            reader.close
          end

          Dir.children(".").should eq [name]
        end
      end
    end
  end

  it "waits for another process that is writing instead of failing at once" do
    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
    persist.db.query_one("PRAGMA busy_timeout", as: Int64).should be > 0
  ensure
    persist.try(&.close)
  end

  it "has every commit on disk before it goes on" do
    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
    full = 2
    persist.db.query_one("PRAGMA synchronous", as: Int64).should eq full
  ensure
    persist.try(&.close)
  end

  it "closes without the error of a statement that has failed before" do
    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
    persist.migrate!
    persist.db.exec("CREATE TRIGGER disk_full BEFORE INSERT ON credentials BEGIN SELECT RAISE(ABORT, 'disk full'); END")
    expect_raises(SQLite3::Exception, "disk full") do
      persist.db.exec("INSERT INTO credentials (id, external_id, kind, name, created_at, updated_at) VALUES ('a', 'a', 'EnvFile', 'a', '', '')")
    end

    persist.close
  end

  it "waits for whoever is writing before it lets others read beside it" do
    with_file do |path|
      persist = Database.new(path)
      persist.migrate!
      DB.connect("sqlite3:#{path}") do |other|
        other.exec("BEGIN IMMEDIATE")
        spawn { other.exec("COMMIT") }

        persist.allow_concurrent_readers

        persist.db.query_one("PRAGMA journal_mode", as: String).should eq "wal"
      end
    ensure
      persist.try(&.close)
    end
  end

  it "gives up on that when somebody writes for longer than its patience lasts" do
    with_file do |path|
      persist = Database.new(path, patience: 50.milliseconds)
      persist.migrate!
      refusal = nil
      ended = Channel(Nil).new
      DB.connect("sqlite3:#{path}") do |other|
        other.exec("BEGIN IMMEDIATE")
        spawn do
          persist.allow_concurrent_readers
        rescue ex : SQLite3::Exception
          refusal = ex.message
        ensure
          ended.close
        end
        select
        when ended.receive?
        when timeout(DaemonSpec::PATIENCE)
        end
        other.exec("COMMIT")
      end
      ended.receive?

      refusal.should eq "database is locked"
    ensure
      persist.try(&.close)
    end
  end

  {"that nobody else has open" => false, "that a daemon has open" => true}.each do |state, in_use|
    it "refuses every change to a file #{state} when it was opened to read" do
      with_file do |path|
        daemon = Database.new(path)
        daemon.migrate!
        daemon.allow_concurrent_readers
        daemon.credentials.insert(credential("stored"))
        daemon.close unless in_use
        File.exists?("#{path}-wal").should eq in_use
        reader = Database.new(path, read_only: true)

        expect_raises(SQLite3::Exception, "readonly") { reader.credentials.insert(credential) }

        reader.credentials.all.map(&.name).should eq ["stored"]
      ensure
        reader.try(&.close)
        daemon.try(&.close)
      end
    end
  end

  describe "while_in_flight" do
    it "keeps everything that its block has done, or nothing of it" do
      persist = Database.new(":memory:")
      persist.migrate!
      before, rotation = credential("before"), open_rotation(persist)
      persist.credentials.insert(before)
      change = ->(repos : CRE::Persistence::Repos) do
        repos.rotations.update_state(rotation.id, :committing)
        repos.credentials.update(before.copy_with(name: "after"))
      end
      found = -> { {persist.rotations.in_flight.first.state.to_s, persist.credentials.all.first.name} }

      expect_raises(Exception, "no room") do
        persist.while_in_flight(rotation.id) do |repos|
          change.call(repos)
          raise "no room"
        end
      end
      found.call.should eq({"Generating", "before"})

      persist.while_in_flight(rotation.id) { |repos| change.call(repos) }.should be_true
      found.call.should eq({"Committing", "after"})
    ensure
      persist.try(&.close)
    end

    it "does not run its block for a rotation that has ended, or that there is not" do
      persist = Database.new(":memory:")
      persist.migrate!
      ended = open_rotation(persist)
      persist.rotations.update_state(ended.id, :inconsistent)

      {ended.id, UUID.random}.each do |id|
        persist.while_in_flight(id) { |_repos| fail("nothing may happen for it any more") }.should be_false
      end
    ensure
      persist.try(&.close)
    end

    it "lets no other process end the rotation while its block runs" do
      with_file do |path|
        persist, other = Database.new(path), Database.new(path)
        persist.migrate!
        persist.allow_concurrent_readers
        other.db.exec("PRAGMA busy_timeout = 0")
        rotation = open_rotation(persist)

        held = persist.while_in_flight(rotation.id) do |_repos|
          expect_raises(SQLite3::Exception, "locked") { other.rotations.update_state(rotation.id, :inconsistent) }
        end

        held.should be_true
        other.rotations.update_state(rotation.id, :inconsistent).should be_true
      ensure
        persist.try(&.close)
        other.try(&.close)
      end
    end
  end

  it "undoes a migration step that fails part way, so the next start can run it again" do
    persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
    persist.db.exec("CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)")
    CRE::Persistence::Sqlite::Migrations::MIGRATIONS.first(2).each do |step|
      step.statements.each { |statement| persist.db.exec(statement) }
      persist.db.exec("INSERT INTO schema_migrations (version) VALUES (?)", step.version)
    end
    persist.db.exec("INSERT INTO credentials (id, external_id, kind, name, created_at, updated_at) VALUES ('a', 'a', 'EnvFile', 'a', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')")
    persist.db.exec("CREATE TRIGGER not_now BEFORE UPDATE ON credentials BEGIN SELECT RAISE(ABORT, 'not now'); END")
    expect_raises(Exception, "not now") { persist.migrate! }
    persist.db.exec("DROP TRIGGER not_now")

    persist.migrate!

    persist.db.query_one("SELECT last_rotated_at FROM credentials", as: String).should eq "2026-01-01T00:00:00Z"
  ensure
    persist.try(&.close)
  end

  it "leaves a migration step alone that another process has applied since the first look" do
    persist = Database.new(":memory:")
    persist.db.exec("CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)")
    persist.db.exec("CREATE TRIGGER another_process AFTER INSERT ON schema_migrations WHEN NEW.version = 1 BEGIN INSERT INTO schema_migrations (version) VALUES (2); END")

    persist.migrate!

    persist.db.query_all("SELECT version FROM schema_migrations ORDER BY version", as: Int32).should eq CRE::Persistence::Sqlite::Migrations::MIGRATIONS.map(&.version)
    persist.db.query_one("SELECT count(*) FROM sqlite_master WHERE name = 'audit_events_no_update'", as: Int32).should eq 0
  ensure
    persist.try(&.close)
  end

  describe "credentials repo" do
    it "round-trips a credential" do
      persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
      persist.migrate!

      c = CRE::Domain::Credential.new(
        id: UUID.random,
        external_id: "ext-1",
        kind: CRE::Domain::CredentialKind::EnvFile,
        name: "test",
        tags: {"env" => "dev"} of String => String,
      )

      persist.credentials.insert(c)
      found = persist.credentials.find(c.id).not_nil!

      found.name.should eq "test"
      found.tag("env").should eq "dev"
      found.kind.env_file?.should be_true
    ensure
      persist.try(&.close)
    end

    it "takes the seed statements of the configuration guide, and each one can be rotated" do
      persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
      persist.migrate!
      SeedExamples::STATEMENTS.each { |sql| persist.db.exec(sql) }
      SeedExamples.should_be_rotatable(persist)
    ensure
      persist.try(&.close)
    end

    it "separates rows it cannot read from the ones it can" do
      persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
      persist.migrate!
      time = "'2020-01-01T00:00:00Z'"
      unreadable = Array.new(4) { UUID.random.to_s } << UUID.random.to_s.upcase
      {
        "'#{unreadable[0]}', 'a', 'EnvFile', 'x', '{\"bytes\":32}', #{time}, #{time}",
        "'#{unreadable[1]}', 'b', 'Nonsense', 'x', '{}', #{time}, #{time}",
        "'#{unreadable[2]}', 'c', 'EnvFile', 'x', '{}', '2020-01-01 00:00:00', #{time}",
        "'#{unreadable[3]}', 'd', 'EnvFile', 'x', x'00ff', #{time}, #{time}",
        "'#{unreadable[4]}', 'h', 'EnvFile', 'x', '{}', #{time}, #{time}",
        "NULL, 'e', 'EnvFile', 'x', '{}', #{time}, #{time}",
        "x'00ff', 'f', 'EnvFile', 'x', '{}', #{time}, #{time}",
        "'#{UUID.random}', 'g', 'EnvFile', 'good', '{}', #{time}, #{time}",
      }.each { |values| persist.db.exec("INSERT INTO credentials (id, external_id, kind, name, tags, created_at, updated_at) VALUES (#{values})") }

      persist.credentials.all.map(&.name).should eq ["good"]
      persist.credentials.unreadable.map(&.id).should eq unreadable + ["", "Bytes[0, 255]"]
    ensure
      persist.try(&.close)
    end

    it "all returns every credential" do
      persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
      persist.migrate!
      3.times do |i|
        persist.credentials.insert(
          CRE::Domain::Credential.new(
            id: UUID.random, external_id: "e#{i}",
            kind: CRE::Domain::CredentialKind::EnvFile,
            name: "n#{i}", tags: {} of String => String,
          )
        )
      end
      persist.credentials.all.size.should eq 3
    ensure
      persist.try(&.close)
    end

    it "update mutates name and tags" do
      persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
      persist.migrate!
      id = UUID.random
      persist.credentials.insert(
        CRE::Domain::Credential.new(
          id: id, external_id: "e", kind: CRE::Domain::CredentialKind::EnvFile,
          name: "before", tags: {} of String => String,
        )
      )
      persist.credentials.update(
        CRE::Domain::Credential.new(
          id: id, external_id: "e", kind: CRE::Domain::CredentialKind::EnvFile,
          name: "after", tags: {"k" => "v"} of String => String,
        )
      )
      found = persist.credentials.find(id).not_nil!
      found.name.should eq "after"
      found.tag("k").should eq "v"
    ensure
      persist.try(&.close)
    end
  end

  describe "versions repo" do
    it "round-trips a credential version with bytes" do
      persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
      persist.migrate!

      cred = CRE::Domain::Credential.new(
        id: UUID.random, external_id: "v-test",
        kind: CRE::Domain::CredentialKind::EnvFile,
        name: "v", tags: {} of String => String,
      )
      persist.credentials.insert(cred)

      v = CRE::Domain::CredentialVersion.new(
        id: UUID.random,
        credential_id: cred.id,
        ciphertext: Bytes[1, 2, 3, 4],
        dek_wrapped: Bytes[9, 8, 7],
        kek_version: 1,
        algorithm_id: 1_i16,
      )
      persist.versions.insert(v)

      found = persist.versions.find(v.id).not_nil!
      found.ciphertext.should eq Bytes[1, 2, 3, 4]
      found.dek_wrapped.should eq Bytes[9, 8, 7]
      found.algorithm_id.should eq 1_i16
    ensure
      persist.try(&.close)
    end

    it "revoke marks revoked_at" do
      persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
      persist.migrate!
      cred = CRE::Domain::Credential.new(
        id: UUID.random, external_id: "rev",
        kind: CRE::Domain::CredentialKind::EnvFile,
        name: "n", tags: {} of String => String,
      )
      persist.credentials.insert(cred)
      v = CRE::Domain::CredentialVersion.new(
        id: UUID.random, credential_id: cred.id,
        ciphertext: Bytes.new(0), dek_wrapped: Bytes.new(0),
        kek_version: 1, algorithm_id: 1_i16,
      )
      persist.versions.insert(v)
      persist.versions.revoke(v.id)

      found = persist.versions.find(v.id).not_nil!
      found.revoked?.should be_true
    ensure
      persist.try(&.close)
    end
  end

  describe "rotations repo" do
    it "tracks state transitions and in_flight filtering" do
      persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
      persist.migrate!
      cred_id = UUID.random
      persist.credentials.insert(
        CRE::Domain::Credential.new(
          id: cred_id, external_id: "rot", kind: CRE::Domain::CredentialKind::EnvFile,
          name: "n", tags: {} of String => String,
        )
      )

      r1 = CRE::Persistence::RotationRecord.new(
        id: UUID.random, credential_id: cred_id,
        rotator_kind: :env_file, state: :generating,
        started_at: Time.utc, completed_at: nil, failure_reason: nil,
      )
      r2 = CRE::Persistence::RotationRecord.new(
        id: UUID.random, credential_id: cred_id,
        rotator_kind: :env_file, state: :completed,
        started_at: Time.utc, completed_at: Time.utc, failure_reason: nil,
      )
      persist.rotations.insert(r2).should be_true
      persist.rotations.insert(r1).should be_true

      persist.rotations.in_flight.map(&.id).should eq [r1.id]
      persist.rotations.update_state(r1.id, :completed)
      persist.rotations.in_flight.size.should eq 0
    ensure
      persist.try(&.close)
    end

    it "changes a rotation until it has ended, and says so when it has" do
      persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
      persist.migrate!
      rotation = CRE::Persistence::RotationRecord.new(
        id: UUID.random, credential_id: UUID.random, rotator_kind: :env_file, state: :generating,
        started_at: Time.utc, completed_at: nil, failure_reason: nil,
      )
      persist.rotations.insert(rotation)

      persist.rotations.update_state(rotation.id, :applying).should be_true
      persist.rotations.update_state(rotation.id, :inconsistent, "interrupted").should be_true
      persist.rotations.update_state(rotation.id, :completed).should be_false
      persist.rotations.update_state(UUID.random, :completed).should be_false

      persist.db.query_one("SELECT state, failure_reason FROM rotations", as: {String, String}).should eq({"Inconsistent", "interrupted"})
    ensure
      persist.try(&.close)
    end

    it "keeps the channels of a rotation, before it has ended and afterwards" do
      persist = Database.new(":memory:")
      persist.migrate!
      channels = CRE::Policy::Channel.values
      told = {[] of CRE::Policy::Channel, [channels.last], channels}.to_h do |names|
        rotation = CRE::Persistence::RotationRecord.new(
          id: UUID.random, credential_id: UUID.random, rotator_kind: :env_file, state: :generating,
          started_at: Time.utc, completed_at: nil, failure_reason: nil, channels: names,
        )
        persist.rotations.insert(rotation)
        {rotation.id, names}
      end

      persist.rotations.in_flight.to_h { |rotation| {rotation.id, rotation.channels} }.should eq told
      told.each_key { |id| persist.rotations.update_state(id, :failed) }
      persist.rotations.unrecorded.to_h { |rotation| {rotation.id, rotation.channels} }.should eq told
    ensure
      persist.try(&.close)
    end

    it "lists a rotation that has ended until it is marked as recorded" do
      persist = Database.new(":memory:")
      persist.migrate!
      ended, running = open_rotation(persist), open_rotation(persist)
      persist.rotations.update_state(ended.id, :failed, "denied")
      persist.rotations.update_state(running.id, :applying)

      persist.rotations.unrecorded.map { |rotation| {rotation.id, rotation.failure_reason} }.should eq [{ended.id, "denied"}]
      persist.rotations.mark_recorded(ended.id)
      persist.rotations.unrecorded.should be_empty
    ensure
      persist.try(&.close)
    end

    it "refuses a second rotation of a credential while one is in flight" do
      persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
      persist.migrate!
      rotation = ->(credential_id : UUID) do
        CRE::Persistence::RotationRecord.new(
          id: UUID.random, credential_id: credential_id, rotator_kind: :env_file, state: :generating,
          started_at: Time.utc, completed_at: nil, failure_reason: nil,
        )
      end
      credential_id = UUID.random
      first = rotation.call(credential_id)

      persist.rotations.insert(first).should be_true
      persist.rotations.insert(rotation.call(credential_id)).should be_false
      persist.rotations.insert(rotation.call(UUID.random)).should be_true
      persist.rotations.update_state(first.id, :failed)
      persist.rotations.insert(rotation.call(credential_id)).should be_true
    ensure
      persist.try(&.close)
    end
  end

  describe "audit repo" do
    it "appends and reads back entries; latest_hash returns genesis when empty" do
      persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
      persist.migrate!

      persist.audit.latest_hash.should eq CRE::Persistence::Sqlite::AuditRepo::GENESIS_HASH
      persist.audit.latest_seq.should eq 0_i64

      entry = CRE::Persistence::AuditEntry.new(
        seq: 0_i64, event_id: UUID.random,
        occurred_at: Time.utc, event_type: "test",
        actor: "system", target_id: nil,
        payload: %({"k":"v"}),
        prev_hash: Bytes.new(32, 0_u8),
        content_hash: Bytes.new(32, 0xaa_u8),
        hmac: Bytes.new(32, 0xbb_u8),
        hmac_key_version: 1,
      )
      persist.audit.append(entry)

      persist.audit.latest_seq.should eq 1_i64
      persist.audit.latest_hash.should eq Bytes.new(32, 0xaa_u8)
      rng = persist.audit.range(1_i64, 1_i64)
      rng.size.should eq 1
      rng[0].event_type.should eq "test"
    ensure
      persist.try(&.close)
    end
  end
end
