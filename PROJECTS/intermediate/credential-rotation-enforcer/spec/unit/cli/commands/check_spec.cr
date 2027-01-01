# ===================
# ©AngelaMos | 2026
# check_spec.cr
#
# Tests for 'cre check'
#
# Each test registers its own policies, as the spec binary has none compiled in.
#
# Tests:
#   An overdue credential is found, in whatever way the database is named
#   A missing or foreign database ends with 78 and stays as it is
#   So does one that does not answer, and a result that cannot be written
#   A binary without policies ends with 78 as well
#   Two policies, or a match block that raises, fail at any age
#   A row that cannot be read fails and is named
#   Log lines and errors go to stderr, because stdout carries the JSON
#
# Connects to:
#   check.cr - the code under test
#   cli.cr (support) - runs cre in an empty folder
#   full_disk.cr - makes the write of the result fail
# ===================

require "../../../spec_helper"
require "../../../support/cli"
require "../../../support/full_disk"
require "../../../../src/cre/policy/builder"

private def register_policy(name : String = "rotate-monthly", max_age : Time::Span = 30.days, &matcher : CRE::Domain::Credential -> Bool)
  builder = CRE::Policy::Builder.new(name)
  builder.match(&matcher)
  builder.max_age(max_age)
  builder.enforce(CRE::Policy::Action::NotifyOnly)
  CRE::Policy::REGISTRY << builder.build
end

private def seed_overdue(path : String = "cre.db") : UUID
  seed(400.days, path)
end

private def seed(age : Time::Span, path : String = "cre.db") : UUID
  id = UUID.random
  CliSpec.with_database(path) { |persist| persist.credentials.insert(credential(id, age)) }
  id
end

private def credential(id : UUID, age : Time::Span) : CRE::Domain::Credential
  CRE::Domain::Credential.new(
    id: id, external_id: id.to_s, kind: :env_file, name: "x",
    tags: {} of String => String, created_at: Time.utc - age,
  )
end

describe CRE::Cli::Commands::Check do
  before_each do
    CRE::Policy.clear_registry!
    register_policy { |_credential| true }
  end

  after_each { CRE::Policy.clear_registry! }

  {"cre.db", "sqlite:cre.db", "./cre.db"}.each do |target|
    it "finds an overdue credential through --db=#{target}" do
      CliSpec.workspace do
        id = seed_overdue
        result = CliSpec.run("check", "--db=#{target}", "--output=json")
        result.code.should eq 1
        JSON.parse(result.output).as_a.map(&.["credential_id"]).should eq [id.to_s]
      end
    end
  end

  it "finds an overdue credential through an absolute sqlite: URL" do
    CliSpec.workspace do |directory|
      seed_overdue
      CliSpec.run("check", "--db=sqlite:#{directory}/cre.db").code.should eq 1
    end
  end

  {"DATABASE_URL" => "sqlite:inventory.db", "CRE_DB_PATH" => "inventory.db"}.each do |variable, value|
    it "finds an overdue credential through #{variable}" do
      CliSpec.workspace({variable => value}) do
        seed_overdue("inventory.db")
        CliSpec.run("check").code.should eq 1
      end
    end
  end

  it "stops on a database that does not exist and does not create it" do
    CliSpec.workspace do |directory|
      result = CliSpec.run("check", "--db=sqlite:missing.db")
      result.code.should eq 78
      result.errors.should contain "missing.db"
      Dir.children(directory).should be_empty
    end
  end

  {
    "a Postgres server that does not answer" => {"postgres://cre:hunter2@/cre?host=/nonexistent.sock", "No such file or directory"},
    "a file that is no database"             => {"notes.txt", "file is not a database"},
  }.each do |trouble, (target, reason)|
    it "tells #{trouble} from a violation, and keeps its JSON output free of the error" do
      CliSpec.workspace do
        File.write("notes.txt", "this is a text and no database")
        result = CliSpec.run("check", "--db=#{target}", "--output=json")
        result.code.should eq 78
        result.errors.should contain reason
        result.errors.should_not contain "hunter2"
        result.output.should be_empty
      end
    end
  end

  it "does not pass for a check without violations when its result cannot be written" do
    CliSpec.workspace do
      seed(1.day)
      File.open("violations.json", "w") do |file|
        file.flush_on_newline = STDOUT.flush_on_newline?
        FullDisk.simulate { CliSpec.run("check", "--output=json", output: file) }.code.should eq 78
      end
    end
  end

  it "stops on a database that cre has not set up and leaves it as it is" do
    CliSpec.workspace do
      DB.open("sqlite3:notes.db", &.exec("CREATE TABLE notes (text TEXT)"))
      result = CliSpec.run("check", "--db=notes.db")
      result.code.should eq 78
      result.errors.should contain "notes.db"
      tables = DB.open("sqlite3:notes.db", &.query_all("SELECT name FROM sqlite_master", as: String))
      tables.should eq ["notes"]
    end
  end

  it "stops when no policy is compiled in, because nothing could be reported" do
    CRE::Policy.clear_registry!
    CliSpec.workspace do
      seed_overdue
      result = CliSpec.run("check")
      result.code.should eq 78
      result.errors.should contain "policies/"
    end
  end

  {"an overdue" => 400.days, "a new" => 1.day}.each do |state, age|
    it "fails for #{state} credential that two policies match, because neither is enforced" do
      register_policy("rotate-yearly", 365.days) { |_credential| true }
      CliSpec.workspace do
        id = seed(age)
        result = CliSpec.run("check", "--output=json")
        result.code.should eq 1
        row = JSON.parse(result.output).as_a.first
        row["credential_id"].should eq id.to_s
        row["policy"].should eq "rotate-monthly, rotate-yearly"
      end
    end

    it "fails when a policy cannot tell whether it applies to #{state} credential" do
      CRE::Policy.clear_registry!
      register_policy("tagged") { |credential| credential.tags["env"] == "prod" }
      CliSpec.workspace do
        seed(age)
        result = CliSpec.run("check", "--output=json")
        result.code.should eq 1
        JSON.parse(result.output).as_a.first["reason"].as_s.should contain %(Missing hash key: "env")
      end
    end
  end

  it "passes for a new credential that one policy matches" do
    CliSpec.workspace do
      seed(1.day)
      CliSpec.run("check").code.should eq 0
    end
  end

  it "lists every overdue credential, however many there are" do
    CliSpec.workspace do
      CliSpec.with_database do |persist|
        persist.db.exec("BEGIN")
        300.times { persist.credentials.insert(credential(UUID.random, 400.days)) }
        persist.db.exec("COMMIT")
      end
      JSON.parse(CliSpec.run("check", "--output=json").output).as_a.size.should eq 300
    end
  end

  it "fails and names the row when a credential cannot be read" do
    CliSpec.workspace do
      id = UUID.random.to_s
      CliSpec.with_database do |persist|
        persist.db.exec("INSERT INTO credentials (id, external_id, kind, name, tags, created_at, updated_at) VALUES ('#{id}', 'x', 'EnvFile', 'x', '{\"bytes\":32}', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')")
      end
      result = CliSpec.run("check", "--output=json")
      result.code.should eq 1
      row = JSON.parse(result.output).as_a.first
      row["credential_id"].should eq id
      row["policy"].raw.should be_nil
      row["reason"].as_s.should contain "cannot be read"
    end
  end

  it "sends log lines to stderr, because stdout carries the JSON" do
    CliSpec.workspace do
      seed_overdue
      CliSpec.run("check", "--output=json")
      Log.for("cre.credentials").backend.as(Log::IOBackend).io.should be STDERR
    end
  end
end
