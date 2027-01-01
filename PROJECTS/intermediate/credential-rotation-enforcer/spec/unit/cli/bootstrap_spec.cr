# ===================
# ©AngelaMos | 2026
# bootstrap_spec.cr
#
# Tests for what bootstrap.cr makes of options and environment variables
#
# Tests:
#   The database is the one of --db, DATABASE_URL, CRE_DB_PATH, then ./cre.db
#   An empty variable is skipped, and a misspelled scheme is an error
#   A key that is not 64 hex characters is an error that names its variable
#   A log line that cannot be written is lost, and the next one is not
#   The GitHub rotator is only registered together with an emulator
#
# Connects to:
#   bootstrap.cr - the code under test
#   cli.cr (support) - sets the variables and lists the registered rotators
#   full_disk.cr - makes a write to the log fail
# ===================

require "../../spec_helper"
require "../../support/cli"
require "../../support/full_disk"

private alias Bootstrap = CRE::Cli::Bootstrap

describe Bootstrap do
  describe "database_url" do
    it "prefers --db, then DATABASE_URL, then CRE_DB_PATH, then ./cre.db" do
      CliSpec.workspace do
        Bootstrap.database_url(nil).should eq "sqlite:cre.db"
        ENV["CRE_DB_PATH"] = "/var/lib/cre/cre.db"
        Bootstrap.database_url(nil).should eq "sqlite:/var/lib/cre/cre.db"
        ENV["DATABASE_URL"] = "postgres://cre@db/cre"
        Bootstrap.database_url(nil).should eq "postgres://cre@db/cre"
        Bootstrap.database_url("sqlite:other.db").should eq "sqlite:other.db"
      end
    end

    it "skips a variable that is set but empty" do
      CliSpec.workspace({"DATABASE_URL" => "", "CRE_DB_PATH" => "log.db"}) do
        Bootstrap.database_url(nil).should eq "sqlite:log.db"
      end
    end

    it "reads a value without a scheme as a SQLite path" do
      Bootstrap.database_url("/abs/cre.db").should eq "sqlite:/abs/cre.db"
      Bootstrap.database_url(":memory:").should eq "sqlite::memory:"
    end

    it "does not take a misspelled scheme for a file name" do
      {"sqlite3:cre.db", "postgress://cre@db/cre", "mysql://cre@db/cre"}.each do |target|
        expect_raises(Bootstrap::ConfigError, target) { Bootstrap.build_persistence(Bootstrap.database_url(target)) }
      end
    end
  end

  it "names the variable when a key is not 64 hex characters" do
    {"abcd", "z" * 64}.each do |value|
      CliSpec.workspace({"CRE_HMAC_KEY_HEX" => value, "CRE_KEK_HEX" => value, "CRE_SIGNING_KEY_HEX" => value}) do
        expect_raises(Bootstrap::ConfigError, "CRE_HMAC_KEY_HEX") { Bootstrap.require_hmac_key }
        expect_raises(Bootstrap::ConfigError, "CRE_KEK_HEX") { Bootstrap.require_envelope }
        expect_raises(Bootstrap::ConfigError, "CRE_SIGNING_KEY_HEX") { Bootstrap.signer }
      end
    end
  end

  it "lets a daemon go on that cannot write its log" do
    directory = File.tempname("cre_log_")
    Dir.mkdir(directory)
    log = File.open("#{directory}/cre.log", "a")
    Bootstrap.log_to(log, :sync)

    FullDisk.simulate { Log.for("cre.spec").error { "lost" } }
    Log.for("cre.spec").error { "the disk has room again" }

    File.read(log.path).should contain "the disk has room again"
  ensure
    Log.setup_from_env(default_level: :none)
    log.try(&.close)
    FileUtils.rm_rf(directory) if directory
  end

  describe "register_rotators" do
    it "leaves the GitHub rotator out, and says why, when no emulator is configured" do
      CliSpec.workspace({"GITHUB_TOKEN" => "t"}) do
        io = IO::Memory.new
        CliSpec.registered_kinds(io).should eq [:env_file]
        io.to_s.should contain "GITHUB_API_BASE"
      end
    end

    it "registers the GitHub rotator against GITHUB_API_BASE" do
      CliSpec.workspace({"GITHUB_TOKEN" => "t", "GITHUB_API_BASE" => "http://127.0.0.1:7115"}) do
        CliSpec.registered_kinds.should contain(:github_pat)
      end
    end
  end
end
