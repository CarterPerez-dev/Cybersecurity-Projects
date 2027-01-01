# ===================
# ©AngelaMos | 2026
# cli_spec.cr
#
# Tests for the command line as a whole: exit codes, help and errors
#
# Tests:
#   Usage, help, version and an unknown subcommand give their exit codes
#   So do an empty list of policies, an unknown policy and an empty inventory
#   A database that cannot be opened is named, and its password is not
#   Every command that opens a database explains --db in its help
#
# Connects to:
#   cli.cr (src) - dispatch is the code under test
#   cli.cr (support) - runs a command in an empty folder
#   builder.cr - builds the policy that check needs
# ===================

require "../../spec_helper"
require "../../support/cli"
require "../../../src/cre/cli/cli"
require "../../../src/cre/policy/builder"

describe CRE::Cli do
  it "prints usage when no args given and exits 64" do
    io = IO::Memory.new
    code = CRE::Cli.dispatch([] of String, io)
    code.should eq 64
    io.to_s.should contain "Subcommands"
  end

  it "prints usage on help" do
    io = IO::Memory.new
    code = CRE::Cli.dispatch(["help"], io)
    code.should eq 0
    io.to_s.should contain "Subcommands"
  end

  it "prints version on version subcommand" do
    io = IO::Memory.new
    code = CRE::Cli.dispatch(["version"], io)
    code.should eq 0
    io.to_s.strip.should eq CRE::VERSION
  end

  it "policy list works against an empty registry" do
    CRE::Policy.clear_registry!
    io = IO::Memory.new
    code = CRE::Cli.dispatch(["policy", "list"], io)
    code.should eq 0
    io.to_s.should contain "no policies"
  end

  it "policy show returns 1 on missing policy" do
    CRE::Policy.clear_registry!
    io = IO::Memory.new
    code = CRE::Cli.dispatch(["policy", "show", "nonexistent"], io)
    code.should eq 1
  end

  it "rejects unknown subcommands" do
    io = IO::Memory.new
    code = CRE::Cli.dispatch(["thisisbad"], io)
    code.should eq 64
    io.to_s.should contain "unknown subcommand"
  end

  it "check on empty db returns 0 (no violations)" do
    builder = CRE::Policy::Builder.new("any")
    builder.match { |_credential| true }
    builder.max_age(1.day)
    builder.enforce(CRE::Policy::Action::NotifyOnly)
    CRE::Policy.clear_registry!
    CRE::Policy::REGISTRY << builder.build
    io = IO::Memory.new
    code = CRE::Cli.dispatch(["check", "--db=:memory:"], io)
    code.should eq 0
  ensure
    CRE::Policy.clear_registry!
    Log.setup_from_env(default_level: :none)
  end

  describe "when the database cannot be opened" do
    keys = {"CRE_HMAC_KEY_HEX" => CliSpec::HMAC_KEY_HEX, "CRE_KEK_HEX" => CliSpec::KEK_HEX}

    {"run", "export"}.each do |command|
      it "cre #{command} says which one and why, without the password" do
        CliSpec.workspace(keys.merge({"CRE_SIGNING_KEY_HEX" => CliSpec::SIGNING_KEY_HEX})) do
          result = CliSpec.run(command, "--db=postgres://cre:hunter2@/cre?host=/nonexistent.sock")
          result.code.should eq 1
          result.output.should contain "/nonexistent.sock"
          result.output.should contain "No such file or directory"
          result.output.should_not contain "hunter2"
        end
      end
    end

    it "names the SQLite file" do
      CliSpec.workspace(keys) do
        result = CliSpec.run("run", "--db=sqlite:/nonexistent/cre.db")
        result.code.should eq 1
        result.output.should contain "/nonexistent/cre.db"
      end
    end
  end

  it "explains --db in the help of every command that opens a database" do
    [%w[run], %w[watch], %w[check], %w[rotate], %w[secret show], %w[export], %w[audit verify], %w[migrate]].each do |command|
      io = IO::Memory.new
      CRE::Cli.dispatch(command + ["--help"], io).should eq 0
      io.to_s.should contain CRE::Cli::Bootstrap::DB_OPTION_HELP
    end
  end
end
