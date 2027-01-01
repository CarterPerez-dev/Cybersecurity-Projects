# ===================
# ©AngelaMos | 2026
# read_only_spec.cr
#
# Tests that a command that only reads leaves the database as it is
#
# The database lies in a folder of its own, and the folder has to hold the same
# files with the same content afterwards. Only the content of an -shm file may
# change, because that is an index in which everybody who reads leaves marks.
# take_from_a_daemon copies the files of a database while it is open. Its last
# entries are only in cre.db-wal then. Whoever misses them finds an overdue
# credential and an empty log, so each command ends with another exit code.
#
# Tests:
#   check, audit verify and export read an older schema without upgrading it
#   One that is too old for them gives 78 and stays as it is
#   They leave no file beside a database that a daemon has closed
#   They see what a killed daemon left in a second file, and leave it there
#   All that holds without the right to write, and through a symbolic link
#   There is no new file while they read, so none stays if they are killed
#   They take no change for real that was broken off half-way
#   They read again if somebody changes the database, and print one result
#   rotate and secret show write anyway, so they bring the schema up to date
#
# Connects to:
#   bootstrap.cr - opens the database for them, if need be more than once
#   read_only_file.cr - finds a way to open it without a new file
#   migrations.cr (sqlite) - has OLDEST_READABLE
#   cli.cr (support) - builds a database as an earlier version left it
# ===================

require "digest/sha256"
require "../../spec_helper"
require "../../support/cli"
require "../../support/daemon"

private alias Bootstrap = CRE::Cli::Bootstrap
private alias Database = CRE::Persistence::Sqlite::SqlitePersistence
private alias Migrations = CRE::Persistence::Sqlite::Migrations

private KEYED   = {"CRE_HMAC_KEY_HEX" => CliSpec::HMAC_KEY_HEX, "CRE_KEK_HEX" => CliSpec::KEK_HEX}
private FOLDER  = "archive"
private PATH    = "#{FOLDER}/cre.db"
private LINK    = "latest.db"
private READERS = {"check", "audit verify", "export --framework=soc2 --allow-unsigned --out=evidence.zip"}
private NEWEST  = Migrations::MIGRATIONS.last.version

private CLOSED = {"cre.db"}
private KILLED = {"cre.db", "cre.db-shm", "cre.db-wal"}
private COPIED = {"cre.db", "cre.db-wal"}

private WAYS   = {"by its name" => PATH, "through a link" => LINK}
private RIGHTS = {
  "with the right to write"                    => {0o755, 0o644},
  "without the right to write to the files"    => {0o755, 0o444},
  "without the right to write to their folder" => {0o555, 0o644},
  "without any right to write"                 => {0o555, 0o444},
}

private class MeddlingOutput < IO::Memory
  def write(slice : Bytes) : Nil
    super
    File.touch(PATH, Time.utc + size.hours)
  end
end

private def contents : Hash(String, String)
  Dir.children(FOLDER).sort!.to_h do |name|
    {name, name.ends_with?("-shm") ? "an index" : Digest::SHA256.new.file("#{FOLDER}/#{name}").hexfinal}
  end
end

private def schema_version : Int32
  DB.connect("sqlite3:#{PATH}", &.query_one("SELECT max(version) FROM schema_migrations", as: Int32))
end

private def append(persist : Database, entries : Int32) : Nil
  log = CRE::Audit::AuditLog.new(persist, CliSpec::HMAC_KEY_HEX.hexbytes)
  entries.times { log.append("rotation.failed", "system", UUID.random, {"reason" => "denied"}) }
end

private def write_log(entries : Int32) : Nil
  persist = Database.new(PATH)
  persist.migrate!
  append(persist, entries)
ensure
  persist.try(&.close)
end

private def take_from_a_daemon(files : Enumerable(String)) : Nil
  Dir.mkdir(FOLDER)
  File.symlink(PATH, LINK)
  CliSpec.with_database do |persist|
    overdue = DaemonSpec.credential
    persist.credentials.insert(overdue)
    persist.allow_concurrent_readers
    persist.credentials.update(overdue.copy_with(last_rotated_at: Time.utc))
    append(persist, 3)
    files.each { |name| File.copy(name, "#{FOLDER}/#{name}") }
  end
end

private def with_permissions(folder : Int32, file : Int32, & : ->) : Nil
  Dir.children(FOLDER).each { |name| File.chmod("#{FOLDER}/#{name}", file) }
  File.chmod(FOLDER, folder)
  yield
ensure
  File.chmod(FOLDER, 0o755)
end

describe "a command that only reads" do
  before_each do
    CRE::Policy.clear_registry!
    CRE::Policy::REGISTRY << DaemonSpec.policy
  end

  after_each { CRE::Policy.clear_registry! }

  (Migrations::OLDEST_READABLE..NEWEST).each do |step|
    it "reads a database with schema #{step} and changes nothing in it" do
      CliSpec.workspace(KEYED) do
        Dir.mkdir(FOLDER)
        CliSpec.create_database_at(step, PATH)
        persist = Database.new(PATH)
        persist.credentials.insert(DaemonSpec.credential(age: 1.day))
        append(persist, 3)
        persist.close
        before = contents

        READERS.each { |command| CliSpec.run(command.split + ["--db=#{PATH}"]).code.should eq 0 }

        contents.should eq before
      end
    end
  end

  (1...Migrations::OLDEST_READABLE).each do |step|
    it "refuses a database with schema #{step}, and leaves its upgrade to cre migrate" do
      CliSpec.workspace(KEYED) do
        Dir.mkdir(FOLDER)
        CliSpec.create_database_at(step, PATH)
        before = contents

        READERS.each do |command|
          result = CliSpec.run(command.split + ["--db=#{PATH}"])
          result.code.should eq 78
          result.errors.should contain "cre migrate"
        end

        contents.should eq before
      end
    end
  end

  WAYS.each do |way, name|
    RIGHTS.each do |rights, (folder, file)|
      it "reads a database that a daemon has closed #{way} #{rights}, and leaves no file beside it" do
        CliSpec.workspace(KEYED) do
          Dir.mkdir(FOLDER)
          File.symlink(PATH, LINK)
          write_log(3)
          Database.new(PATH).tap(&.allow_concurrent_readers).close
          before = contents
          before.keys.should eq CLOSED.to_a

          with_permissions(folder, file) do
            READERS.each { |command| CliSpec.run(command.split + ["--db=#{name}"]).code.should eq 0 }

            contents.should eq before
          end
        end
      end

      {"that a killed daemon has left" => KILLED, "that was copied without its index" => COPIED}.each do |origin, files|
        it "sees the last entries of a database #{origin} #{way} #{rights}, and leaves every file as it is" do
          CliSpec.workspace(KEYED) do
            take_from_a_daemon(files)
            before = contents

            with_permissions(folder, file) do
              READERS.each { |command| CliSpec.run(command.split + ["--db=#{name}"]).code.should eq 0 }

              contents.should eq before
            end
            CliSpec.run("audit", "verify", "--db=#{name}").output.should contain "3 entries"
          end
        end
      end
    end
  end

  {"that a daemon has closed" => CLOSED, "that was copied without its index" => COPIED}.each do |origin, files|
    it "has no file of its own beside a database #{origin} while it reads, so none can stay" do
      CliSpec.workspace do
        take_from_a_daemon(files)
        before = contents

        Bootstrap.with_existing_database(PATH) do |persist|
          persist.audit.count
          contents.should eq before
        end
      end
    end
  end

  it "takes away the empty files that somebody left who was interrupted while reading" do
    CliSpec.workspace(KEYED) do
      take_from_a_daemon(KILLED)
      write_log(0)
      File.write("#{PATH}-wal", "")
      File.write("#{PATH}-shm", "")

      CliSpec.run("audit", "verify", "--db=#{PATH}").code.should eq 0

      contents.keys.should eq CLOSED.to_a
    end
  end

  it "takes no change for real that was broken off half-way" do
    CliSpec.workspace(KEYED) do
      Dir.mkdir(FOLDER)
      CliSpec.with_database do |persist|
        100.times { persist.credentials.insert(DaemonSpec.credential(age: 1.day)) }
        persist.db.exec("PRAGMA cache_size = 1")
        persist.db.exec("BEGIN")
        persist.db.exec("UPDATE credentials SET created_at = '2020-01-01T00:00:00Z'")
        {"cre.db", "cre.db-journal"}.each { |name| File.copy(name, "#{FOLDER}/#{name}") }
        persist.db.exec("ROLLBACK")
      end

      CliSpec.run("check", "--db=#{PATH}").code.should eq 0
    end
  end

  describe "when somebody changes the database that it has open" do
    it "reads it again, so that it sees all of the change or nothing of it" do
      CliSpec.workspace do
        Dir.mkdir(FOLDER)
        write_log(3)
        File.touch(PATH, Time.utc - 1.hour)
        seen = [] of Int64

        last_seen = Bootstrap.with_existing_database(PATH) do |persist|
          seen << persist.audit.count
          write_log(1) if seen.size == 1
          seen.last
        end

        seen.should eq [3, 4]
        last_seen.should eq 4
      end
    end

    it "reads a copy again as well when only its log has changed" do
      CliSpec.workspace do
        take_from_a_daemon(COPIED)
        runs = 0

        Bootstrap.with_existing_database(PATH) do |_persist|
          File.touch("#{PATH}-wal", Time.utc - 1.hour) if (runs += 1) == 1
        end

        runs.should eq 2
      end
    end

    it "takes an error for a result of the change, and any other one for what it is" do
      CliSpec.workspace do
        Dir.mkdir(FOLDER)
        write_log(3)
        runs = 0

        expect_raises(Exception, "the second one") do
          Bootstrap.with_existing_database(PATH) do |_persist|
            runs += 1
            File.touch(PATH, Time.utc - 1.hour) if runs == 1
            raise(runs == 1 ? "the first one" : "the second one")
          end
        end

        runs.should eq 2
      end
    end

    it "gives up when the database keeps changing" do
      CliSpec.workspace do
        Dir.mkdir(FOLDER)
        write_log(3)
        runs = 0

        expect_raises(Exception, "keeps changing") do
          Bootstrap.with_existing_database(PATH) do |_persist|
            runs += 1
            File.touch(PATH, Time.utc + runs.hours) if runs <= Bootstrap::READ_ATTEMPTS
          end
        end

        runs.should eq Bootstrap::READ_ATTEMPTS
      end
    end

    READERS.each do |command|
      it "prints the result of 'cre #{command.split("--").first.strip}' once" do
        CliSpec.workspace(KEYED.merge({"CRE_SIGNING_KEY_HEX" => CliSpec::SIGNING_KEY_HEX})) do
          Dir.mkdir(FOLDER)
          write_log(3)

          lines = CliSpec.run(command.split + ["--db=#{PATH}"], output: MeddlingOutput.new).output.lines

          lines.should_not be_empty
          lines.should eq lines.uniq
        end
      end
    end
  end

  it "is neither rotate nor secret show, which bring the schema up to date" do
    {"rotate", "secret show"}.each do |command|
      CliSpec.workspace(KEYED) do
        Dir.mkdir(FOLDER)
        CliSpec.create_database_at(Migrations::OLDEST_READABLE, PATH)

        CliSpec.run(command.split + [UUID.random.to_s, "--db=#{PATH}"]).errors.should contain "credential not found"

        schema_version.should eq NEWEST
      end
    end
  end
end
