# ===================
# ©AngelaMos | 2026
# bootstrap_spec.cr
#
# Tests for what bootstrap.cr makes of options and environment variables
#
# Tests:
#   The database is the one of --db, DATABASE_URL, CRE_DB_PATH, then ./cre.db
#   An empty variable is skipped, and a misspelled scheme is an error
#   The usual forms of a Postgres URL count as well-formed
#   A database URL is shown without its password, whatever is wrong with it
#   So is one that was typed in the wrong place, and the rest stays readable
#   A key that is not 64 hex characters is an error that names its variable
#   An empty variable leaves the daemon with its default setting
#   The timeouts of the environment reach the HTTP requests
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

    it "does not open a database that SQLite would delete again, because the file has no name" do
      expect_raises(Bootstrap::ConfigError, "'sqlite:' names no file") { Bootstrap.build_persistence("sqlite:") }
    end

    it "does not take a misspelled scheme for a file name" do
      {"sqlite3:cre.db", "postgress://cre@db/cre", "mysql://cre@db/cre"}.each do |target|
        expect_raises(Bootstrap::ConfigError, target) { Bootstrap.build_persistence(Bootstrap.database_url(target)) }
      end
    end
  end

  describe "POSTGRES_URL" do
    {
      "postgres://cre:hunter2@db.internal:5432/cre_prod", "postgresql://cre:hun%40ter2@db/cre?sslmode=require&max_pool_size=5",
      "postgres://cre:hunter2@/cre?host=/run/postgresql/.s.PGSQL.5432", "postgres://cre:hunter2@[::1]:5432/cre", "postgres://db/cre",
      "postgres://db/cre?user=cre&password=hun@ter2", "postgres://cre:hunter2@db",
    }.each do |url|
      it "takes #{url}" { url.should match Bootstrap::POSTGRES_URL }
    end
  end

  describe "redact_db_url" do
    {
      "postgres://cre:hunter2@db/cre"                          => "postgres://****:****@db/cre",
      "postgres://:hunter2@127.0.0.1:1/cre"                    => "postgres://****:****@127.0.0.1:1/cre",
      "postgres://cre:hun/ter@2:\n@db/cre"                     => "postgres://****:****@db/cre",
      "postgres://cre@db/cre?password=hunter2&sslmode=require" => "postgres://cre@db/cre?password=****&sslmode=require",
      "postgres://db:5432/cre?user=cre&password=hun@ter2"      => "postgres://db:5432/cre?user=cre&password=****",
      "postgres://db/cre?password=hun&ter2&sslmode=require"    => "postgres://db/cre?password=****&sslmode=require",
      "postgres://db/cre?password=hun;ter2"                    => "postgres://db/cre?password=****",
      "postgres://cre@db/cre?sslpassword=hunter2"              => "postgres://cre@db/cre?sslpassword=****",
      "postgres://cre@db:5432/cre"                             => "postgres://cre@db:5432/cre",
      "postgres:cre:hunter2@db/cre"                            => "****:****@db/cre",
      "postgres:hunter2@db/cre"                                => "****:****@db/cre",
      "postgres:cre:hunter2"                                   => "postgres:****",
      "postgres:/cre:hunter2"                                  => "postgres:/cre:****",
      "postgres:5432"                                          => "postgres:5432",
      "postgres://cre:hunter2/cre"                             => "postgres://cre:****",
      "postgres://cre:5432hunter2"                             => "postgres://cre:****",
      "postgres://db:5432/cre?sslmode=require"                 => "postgres://db:5432/cre?sslmode=require",
      "postgres://[::1]:5432/cre"                              => "postgres://[::1]:5432/cre",
      "sqlite:postgres//cre:hunter2@db/cre"                    => "sqlite:****:****@db/cre",
      "sqlite:/home/me@work/cre.db"                            => "sqlite:/home/me@work/cre.db",
      "sqlite:/var/lib/cre/cre.db"                             => "sqlite:/var/lib/cre/cre.db",
    }.each do |url, shown|
      it "shows #{url.inspect} as #{shown}, and changes nothing more when it is shown again" do
        Bootstrap.redact_db_url(url).should eq shown
        Bootstrap.redact_db_url(shown).should eq shown
      end
    end
  end

  describe "redact_typed" do
    {
      "postgres://cre:hun ter2@db/cre"            => "postgres://****:****@db/cre",
      "--dburl=postgres://cre:hun ter2@db/cre"    => "--dburl=postgres://****:****@db/cre",
      "--dburl=cre:hun ter2@db/cre"               => "--dburl=****:****@db/cre",
      "DATABASE_URL=postgres:cre:hun ter2@db/cre" => "DATABASE_URL=****:****@db/cre",
      "'postgres://cre:hun ter2@db/cre'"          => "'postgres://****:****@db/cre'",
      "cre:hun://ter2@db/cre"                     => "****:****@db/cre",
      "mysql://cre:hun ter2@db/cre"               => "mysql://****:****@db/cre",
      "postgres://db:5432/cre"                    => "postgres://db:5432/cre",
      "backup.db"                                 => "backup.db",
      "C:/data/cre.db"                            => "C:/data/cre.db",
    }.each do |argument, shown|
      it "shows #{argument} as #{shown}, and the text around it as it is" do
        Bootstrap.redact_typed("unexpected argument: #{argument}\nUsage: cre migrate", ["migrate", argument]).should eq "unexpected argument: #{shown}\nUsage: cre migrate"
      end
    end

    it "finds the value behind the option alone, and in the way in which the name of a file is quoted" do
      Bootstrap.redact_typed("not 'cre:hun ter2@db/cre'", ["--interval=cre:hun ter2@db/cre"]).should eq "not '****:****@db/cre'"
      Bootstrap.redact_typed("no file 'cre:hun\\tter2@db/cre'", ["--out=cre:hun\tter2@db/cre"]).should eq "no file '****:****@db/cre'"
    end
  end

  {
    "what the variables say"                    => { {"3", "7", "9", "warn"}, {3, 7.seconds, 9.seconds, Bootstrap::AuditFailureMode::Warn} },
    "the defaults when the variables are empty" => { {"", "", "", ""}, {1, 60.seconds, 300.seconds, Bootstrap::AuditFailureMode::Panic} },
  }.each do |source, (values, settings)|
    it "runs the daemon with #{source}" do
      variables = {"CRE_KEK_VERSION", "CRE_TICK_SECONDS", "CRE_SEAL_INTERVAL_SECONDS", "CRE_AUDIT_FAILURE_MODE"}
      CliSpec.workspace(variables.zip(values).to_h) do
        {Bootstrap.kek_version, Bootstrap.tick_interval(nil), Bootstrap.seal_interval, Bootstrap.audit_failure_mode}.should eq settings
        Bootstrap.tick_interval(5).should eq 5.seconds
      end
    end
  end

  it "gives the timeouts of the environment to every request, and the usual ones without it" do
    CliSpec.workspace({"CRE_HTTP_CONNECT_TIMEOUT_S" => "0.5", "CRE_HTTP_READ_TIMEOUT_S" => "90"}) do
      Bootstrap.apply_http_timeouts
      {CRE::Http.connect_timeout, CRE::Http.read_timeout}.should eq({0.5.seconds, 90.seconds})
    end
    CliSpec.workspace do
      Bootstrap.apply_http_timeouts
      {CRE::Http.connect_timeout, CRE::Http.read_timeout}.should eq({5.seconds, 30.seconds})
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

    it "takes an integration with an empty variable for one that is not configured" do
      {"AWS_SECRET_ACCESS_KEY" => :aws_secretsmgr, "VAULT_TOKEN" => :vault_dynamic, "GITHUB_API_BASE" => :github_pat}.each do |variable, kind|
        CliSpec.workspace(CliSpec::EVERY_INTEGRATION.merge({variable => ""})) do
          CliSpec.registered_kinds.should_not contain(kind)
        end
      end
    end

    it "registers the GitHub rotator against GITHUB_API_BASE" do
      CliSpec.workspace({"GITHUB_TOKEN" => "t", "GITHUB_API_BASE" => "http://127.0.0.1:7115"}) do
        CliSpec.registered_kinds.should contain(:github_pat)
      end
    end
  end
end
