# ===================
# ©AngelaMos | 2026
# sqlite_persistence_spec.cr
#
# Tests for the SQLite database: opening, migrations and the four repos
#
# Tests:
#   A path with blanks, +, %, ? or # opens that very file
#   busy_timeout is set, and synchronous is FULL
#   A migration step that fails part way is undone and can run again
#   The seed statements in CONFIGURATION.md fit the rotators
#   Credentials, versions and audit entries come back as they were stored
#   Rows that cannot be read are kept apart from the others
#   A second rotation of a credential is refused while one is in flight
#
# Connects to:
#   sqlite_persistence.cr, migrations.cr, *_repo.cr (sqlite) - under test
#   seed_examples.cr - takes the statements from CONFIGURATION.md
# ===================

require "file_utils"
require "../../../spec_helper"
require "../../../support/seed_examples"
require "../../../../src/cre/persistence/sqlite/sqlite_persistence"

describe CRE::Persistence::Sqlite::SqlitePersistence do
  it "opens the file it is given, whatever characters the path contains" do
    {"plain.db", "a+b.db", "a b.db", "100%41.db", "a?b#c.db"}.each do |name|
      directory = File.tempname("cre_sqlite_")
      Dir.mkdir(directory)
      persist = CRE::Persistence::Sqlite::SqlitePersistence.new(File.join(directory, name))
      persist.migrate!
      persist.close

      Dir.children(directory).should eq [name]
    ensure
      FileUtils.rm_rf(directory) if directory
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

    it "find_by_external returns the right credential" do
      persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
      persist.migrate!

      c = CRE::Domain::Credential.new(
        id: UUID.random, external_id: "uniq-x",
        kind: CRE::Domain::CredentialKind::GithubPat,
        name: "n", tags: {} of String => String,
      )
      persist.credentials.insert(c)

      found = persist.credentials.find_by_external(
        CRE::Domain::CredentialKind::GithubPat, "uniq-x",
      ).not_nil!
      found.id.should eq c.id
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
