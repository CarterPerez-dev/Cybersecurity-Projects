# ===================
# ©AngelaMos | 2026
# cli_spec.cr
#
# Tests for the command line as a whole: exit codes, help and errors
#
# Tests:
#   Usage, help, version and an unknown subcommand give their exit codes
#   A mistake in any command line gives 64, names itself and runs nothing
#   A malformed variable gives 78 and is named, but not for 'cre version'
#   Errors go to stderr, and the exit code holds when nobody reads them
#   An argument that is no valid UTF-8 is a mistake like any other
#   A database that cannot be opened is named with the reason, not the password
#   No part of a password is shown, wherever a URL stands and whatever it lacks
#   Every command that opens a database explains --db in its help
#
# Connects to:
#   cli.cr (src) - dispatch is the code under test
#   arguments.cr, bootstrap.cr - find the mistakes
#   cli.cr (support) - runs a command in an empty folder
#   daemon.cr (support) - builds the policy that check needs
#   abandoned_output.cr - an output that nobody reads
# ===================

require "../../spec_helper"
require "../../support/abandoned_output"
require "../../support/cli"
require "../../support/daemon"
require "../../../src/cre/cli/cli"

private KEYS   = {"CRE_HMAC_KEY_HEX" => CliSpec::HMAC_KEY_HEX, "CRE_KEK_HEX" => CliSpec::KEK_HEX}
private STORED = "0b6f2c1e-6c1d-4f7e-9a53-3d2a8f5e7b01"

private SECRET_PARTS  = /fair|zest/
private PASSWORDS     = {"fairzest", "fair zest", "fair\tzest", "fair\nzest", "fair\"zest", "fair\\ zest", "fair' zest", "fair@zest", "fair, zest"}
private MISTYPED_URLS = {
  "postgres://cre:PASSWORD@127.0.0.1:1/cre", "postgres:cre:PASSWORD@127.0.0.1:1/cre", "postgres:/cre:PASSWORD@127.0.0.1:1/cre", "cre:PASSWORD@127.0.0.1:1/cre",
  "mysql://cre:PASSWORD@127.0.0.1:1/cre", "'postgres:cre:PASSWORD@127.0.0.1:1/cre'", "DATABASE_URL=postgres:cre:PASSWORD@127.0.0.1:1/cre",
}.to_a.product(PASSWORDS.to_a).map { |url, password| url.sub("PASSWORD", password) } + ["postgres://cre:fairzest", "postgres:cre:fairzest", "postgres:/cre:fairzest"]

describe CRE::Cli do
  before_each do
    CRE::Policy.clear_registry!
    CRE::Policy::REGISTRY << DaemonSpec.policy
  end

  after_each { CRE::Policy.clear_registry! }

  it "prints usage when no args given and exits 64" do
    result = CliSpec.run
    result.code.should eq 64
    result.errors.should contain "Subcommands"
    result.output.should be_empty
  end

  it "prints usage on help" do
    result = CliSpec.run("help")
    result.code.should eq 0
    result.output.should contain "Subcommands"
  end

  it "prints version on version subcommand" do
    result = CliSpec.run("version")
    result.code.should eq 0
    result.output.strip.should eq CRE::VERSION
  end

  it "policy list works against an empty registry" do
    CRE::Policy.clear_registry!
    result = CliSpec.run("policy", "list")
    result.code.should eq 0
    result.output.should contain "no policies"
  end

  it "policy show returns 1 on missing policy" do
    result = CliSpec.run("policy", "show", "nonexistent")
    result.code.should eq 1
    result.errors.should contain "policy not found: nonexistent"
  end

  it "check on empty db returns 0 (no violations)" do
    CliSpec.workspace { CliSpec.run("check", "--db=:memory:").code.should eq 0 }
  end

  describe "after a mistake in the command line" do
    {
      "thisisbad"                     => "unknown subcommand: thisisbad",
      "audit verfy"                   => "unknown audit subcommand: verfy",
      "policy lsit"                   => "unknown policy subcommand: lsit",
      "secret print"                  => "unknown secret subcommand: print",
      "check --outptu=json"           => "Invalid option: --outptu=json",
      "check --output=xml"            => "unknown output format: xml",
      "check backup.db"               => "unexpected argument: backup.db",
      "audit verify backup.db"        => "unexpected argument: backup.db",
      "policy list --output=yaml"     => "unknown output format: yaml",
      "policy show"                   => "<name> is missing",
      "run --interval=abc"            => "--interval takes a whole number from 1 on, not 'abc'",
      "run --interval=0"              => "--interval takes a whole number from 1 on, not '0'",
      "watch --interval=-5"           => "--interval takes a whole number from 1 on, not '-5'",
      "tui-demo --seconds=abc"        => "--seconds takes a whole number from 0 on, not 'abc'",
      "export --framework=made-up"    => "unknown framework: made-up",
      "export --out"                  => "Missing option: --out",
      "rotate"                        => "<credential-id> is missing",
      "rotate not-an-id"              => "not a credential id: not-an-id",
      "rotate #{UUID.empty} --force"  => "Invalid option: --force",
      "rotate #{UUID.empty} and-more" => "unexpected argument: and-more",
      "secret show"                   => "<credential-id> is missing",
      "secret show not-an-id"         => "not a credential id: not-an-id",
      "verify-bundle"                 => "<evidence.zip> is missing",
      "verify-bundle missing.zip"     => "bundle not found: missing.zip",
      "migrate cre.db"                => "unexpected argument: cre.db",
      "version please"                => "unexpected argument: please",
      "run --db="                     => "--db is empty",
      "watch --log="                  => "--log is empty",
      "export --out="                 => "--out is empty",
    }.each do |command, mistake|
      it "exits 64 and runs nothing for 'cre #{command}'" do
        CliSpec.workspace(KEYS.merge({"CRE_SIGNING_KEY_HEX" => CliSpec::SIGNING_KEY_HEX})) do |directory|
          result = CliSpec.run(command.split)
          result.errors.should contain mistake
          result.output.should be_empty
          result.code.should eq 64
          Dir.children(directory).should be_empty
        end
      end
    end
  end

  it "exits 64 for an empty argument behind an option" do
    CliSpec.workspace do |directory|
      result = CliSpec.run("migrate", "--db", "")
      result.code.should eq 64
      result.errors.should contain "an argument is empty"
      Dir.children(directory).should be_empty
    end
  end

  describe "with a variable that is malformed" do
    {
      "CRE_KEK_VERSION"            => {"two", "0", "1.5"},
      "CRE_TICK_SECONDS"           => {"fast", "0", "-60"},
      "CRE_SEAL_INTERVAL_SECONDS"  => {"5m", "0"},
      "CRE_HTTP_CONNECT_TIMEOUT_S" => {"soon", "0"},
      "CRE_HTTP_READ_TIMEOUT_S"    => {"a minute", "-1", "nan"},
      "CRE_AUDIT_FAILURE_MODE"     => {"panik", "ignore"},
    }.each do |variable, values|
      it "exits 78 and names #{variable} before cre run touches the database" do
        values.each do |value|
          CliSpec.workspace(KEYS.merge({variable => value})) do |directory|
            result = CliSpec.run_until(Signal::TERM, "run") { }.not_nil!
            result.errors.should contain "#{variable} must be"
            result.errors.should contain value
            result.code.should eq 78
            Dir.children(directory).should be_empty
          end
        end
      end

      it "takes an empty #{variable} for one that is not set, and runs commands that do not need it anyway" do
        CliSpec.workspace(KEYS.merge({variable => ""})) do
          result = CliSpec.run_until(Signal::TERM, "run") { |output| DaemonSpec.wait_until { output.to_s.includes?("telegram:") } }
          result.try(&.code).should eq 0
        end
        CliSpec.workspace({variable => values.first}) { CliSpec.run("version").code.should eq 0 }
      end
    end

    it "exits 78 and names the list with a chat id that is no number" do
      {"TELEGRAM_VIEWER_CHATS", "TELEGRAM_OPERATOR_CHATS"}.each do |variable|
        CliSpec.workspace(KEYS.merge({"TELEGRAM_TOKEN" => "t", variable => "123,@alice"})) do
          result = CliSpec.run_until(Signal::TERM, "run") { }.not_nil!
          result.errors.should contain variable
          result.errors.should contain "@alice"
          result.code.should eq 78
        end
      end
    end
  end

  it "takes an argument that is no valid text for a mistake like any other" do
    CliSpec.workspace do
      {[String.new(Bytes[0xff])], ["migrate", String.new("postgres://cre:\xff@db/cre".to_slice)]}.each do |arguments|
        CliSpec.run(arguments).code.should eq 64
      end
    end
  end

  it "keeps its exit code when nobody reads its errors any more" do
    CRE::Cli.dispatch(["thisisbad"], IO::Memory.new, AbandonedOutput.new).should eq 64
  end

  describe "when the database cannot be opened" do
    {"run", "export"}.each do |command|
      it "cre #{command} says which one and why, without the password" do
        CliSpec.workspace(KEYS.merge({"CRE_SIGNING_KEY_HEX" => CliSpec::SIGNING_KEY_HEX})) do
          result = CliSpec.run(command, "--db=postgres://cre:hunter2@/cre?host=/nonexistent.sock")
          result.code.should eq 1
          result.errors.should contain "/nonexistent.sock"
          result.errors.should contain "No such file or directory"
          result.errors.should_not contain "hunter2"
        end
      end
    end

    {
      "postgres://cre:hun@ter2@127.0.0.1:1/cre", "postgres://cre:hun/ter2@127.0.0.1:1/cre", "postgres://cre:77?ter2@127.0.0.1:1/cre",
      "postgres://cre:77#ter2@127.0.0.1:1/cre", "postgres:cre:ter2@127.0.0.1/cre", "cre:ter2@127.0.0.1/cre", "mysql://cre:ter2@127.0.0.1/cre",
      "postgres://cre:hun:ter2@127.0.0.1:1/cre", "postgres://cre:hun+ter2@127.0.0.1:1/cre", "postgres://cre:hunter2/cre",
    }.each do |url|
      it "shows no part of the password in #{url}, and says that the URL is wrong" do
        CliSpec.workspace do
          {"check", "migrate"}.each do |command|
            result = CliSpec.run(command, "--db=#{url}")
            result.code.should eq 78
            result.errors.should match /malformed database URL|unknown database URL/
            result.errors.should_not match /ter2|77|hun/
          end
        end
      end
    end

    {'@' => "%40", '/' => "%2F", '?' => "%3F", '#' => "%23", ':' => "%3A", '+' => "%2B"}.each do |character, encoded|
      it "says how to write a password that has #{character} in it, and takes it then" do
        CliSpec.workspace do
          CliSpec.run("check", "--db=postgres://cre:hun#{character}ter2@127.0.0.1:1/cre").errors.should contain encoded
          CliSpec.run("check", "--db=postgres://cre:hun#{encoded}ter2@/cre?host=/nonexistent.sock").errors.should contain "No such file or directory"
        end
      end
    end

    {"audit verify %s", "rotate %s", "check --dburl=%s", "%s"}.each do |command|
      it "shows no password either when the URL is in the wrong place, as in 'cre #{command % "URL"}'" do
        CliSpec.workspace do
          result = CliSpec.run((command % "postgres://cre:hunter2@db/cre").split)
          result.code.should eq 64
          result.errors.should contain "postgres://****:****@db/cre"
          result.errors.should_not contain "hunter2"
        end
      end
    end

    {
      "URL", "audit URL", "audit verify URL", "audit verify --public-key=URL", "check --output=URL", "check --db URL", "export --framework=URL",
      "export --allow-unsigned --out=URL", "migrate URL", "policy URL", "policy show URL", "rotate URL", "run --interval=URL", "secret URL",
      "secret show URL", "secret show #{STORED} --version=URL", "verify-bundle URL", "watch --log=URL", "version URL",
    }.each do |command|
      names_a_new_file = command.matches?(/--(out|log)=/)
      it "shows no part of a password in 'cre #{command}', whatever is in it and whatever the URL lacks" do
        CliSpec.workspace(KEYS) do
          CliSpec.write_audit_log
          CliSpec.with_database(&.credentials.insert(DaemonSpec.credential.copy_with(id: UUID.new(STORED))))
          MISTYPED_URLS.each do |url|
            next if names_a_new_file && !url.includes?('/')
            result = CliSpec.run(command.split.map(&.sub("URL", url)))

            result.code.should_not eq 0
            result.errors.should_not be_empty
            (result.output + result.errors).should_not match SECRET_PARTS
          end
        end
      end
    end

    {"CRE_TICK_SECONDS", "CRE_SEAL_INTERVAL_SECONDS", "CRE_KEK_VERSION", "CRE_AUDIT_FAILURE_MODE", "CRE_HTTP_READ_TIMEOUT_S", "TELEGRAM_VIEWER_CHATS", "CRE_DB_PATH"}.each do |variable|
      it "shows no part of a password that is in #{variable}" do
        MISTYPED_URLS.each do |url|
          CliSpec.workspace(KEYS.merge({"TELEGRAM_TOKEN" => "t", variable => url})) do
            result = CliSpec.run("run")

            result.code.should_not eq 0
            result.errors.should_not be_empty
            result.errors.should_not match SECRET_PARTS
          end
        end
      end
    end

    it "names the SQLite file and says why" do
      CliSpec.workspace(KEYS) do
        result = CliSpec.run("run", "--db=sqlite:/nonexistent/cre.db")
        result.code.should eq 1
        result.errors.should contain "/nonexistent/cre.db: unable to open database file: No such file or directory"

        Dir.mkdir("a-folder")
        CliSpec.run("run", "--db=a-folder").errors.should contain "sqlite:a-folder: unable to open database file: Is a directory"

        File.write("notes.txt", "this is a text and no database")
        CliSpec.run("run", "--db=notes.txt").errors.should contain "sqlite:notes.txt: file is not a database"
      end
    end
  end

  it "explains --db in the help of every command that opens a database" do
    [%w[run], %w[watch], %w[check], %w[rotate], %w[secret show], %w[export], %w[audit verify], %w[migrate]].each do |command|
      result = CliSpec.run(command + ["--help"])
      result.code.should eq 0
      result.output.should contain CRE::Cli::Bootstrap::DB_OPTION_HELP
    end
  end
end
