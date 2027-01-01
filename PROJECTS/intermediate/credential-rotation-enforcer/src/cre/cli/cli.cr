# ===================
# ©AngelaMos | 2026
# cli.cr
#
# Runs the subcommand that the command line names
#
# dispatch returns the exit code of cre: 64 for a mistake in the command line,
# 78 for a mistake in the configuration (EX_USAGE and EX_CONFIG in sysexits.h),
# and 1 for any other error. The commands add codes of their own, such as 2 for
# a broken audit log. 'cre check' needs 1 for a violation, so whatever keeps it
# from checking gives 78. Errors go to stderr, because the output of a command
# may be JSON or a secret that goes into a file. They repeat what was typed, and
# that may be a database URL in the wrong place, so its password is taken out.
#
# Key exports:
#   dispatch - takes the arguments, and where output and errors go
#   USAGE - the text of 'cre help'
#
# Connects to:
#   cre.cr, cre_demo.cr - exit with what dispatch returns
#   commands.cr - loads the subcommands
#   arguments.cr - has the error that gives 64
#   bootstrap.cr, persistence.cr - have the two errors that give 78
#   bootstrap.cr - takes the password out of what was typed, in redact_typed
#   explain.cr - words every other error, causes included
# ===================

require "../explain"
require "./arguments"
require "./best_effort_output"
require "./bootstrap"
require "./output"
require "./commands"

module CRE::Cli
  EX_USAGE  = 64
  EX_CONFIG = 78

  USAGE = <<-USAGE
  cre - Credential Rotation Enforcer

  Usage: cre <subcommand> [options]

  Subcommands:
    run                          headless daemon (production / systemd)
    watch                        engine + live TUI in same process
    check                        evaluate policies once, exit non-zero on violations
    rotate <credential-id>       manually rotate a single credential
    secret show <credential-id>  print a stored secret (recorded in the audit log)
    policy list                  list compiled-in policies
    policy show <name>           inspect one policy
    export --framework=<name>    generate signed compliance evidence bundle
    audit verify                 verify hash chain + HMAC ratchet + Merkle batches
    audit public-key             print the key that batches and bundles verify under
    verify-bundle <zip>          verify a compliance evidence ZIP offline
    migrate                      create or upgrade the database schema
    demo                         tier-1 zero-deps demo (SQLite + .env rotator)
    tui-demo                     8-second TUI preview with synthetic events
    version                      print version
    help                         this message

  Common options:
    --db=URL                     #{Bootstrap::DB_OPTION_HELP}
    --output=human|json|ndjson   output format of check and policy list (default: human)

  'cre <subcommand> --help' lists every option of a subcommand.
  USAGE

  def self.dispatch(argv : Array(String), io : IO = STDOUT, errors : IO = STDERR) : Int32
    arguments = argv.dup
    begin
      run(argv, io, BestEffortOutput.new(errors))
    rescue ex
      code, message = describe(ex)
      BestEffortOutput.new(errors).puts(Bootstrap.redact_typed(message, arguments))
      code
    end
  end

  private def self.run(argv : Array(String), io : IO, errors : IO) : Int32
    case subcommand = argv.shift?
    when "help", "--help", "-h"
      io.puts USAGE
      0
    when "run"           then Commands::Run.new.execute(argv, io)
    when "watch"         then Commands::Watch.new.execute(argv, io)
    when "check"         then Commands::Check.new.execute(argv, io)
    when "rotate"        then Commands::Rotate.new.execute(argv, io)
    when "secret"        then Commands::Secret.new(errors).execute(argv, io)
    when "policy"        then Commands::Policy.new.execute(argv, io)
    when "export"        then Commands::Export.new.execute(argv, io)
    when "audit"         then Commands::Audit.new.execute(argv, io)
    when "verify-bundle" then Commands::VerifyBundle.new.execute(argv, io)
    when "migrate"       then Commands::Migrate.new.execute(argv, io)
    when "demo"          then Commands::Demo.new.execute(argv, io)
    when "tui-demo"      then Commands::TuiDemo.new.execute(argv, io)
    when "version"       then Commands::Version.new.execute(argv, io)
    when nil             then raise UsageError.new("a subcommand is missing\n#{USAGE}")
    else                      raise UsageError.new("unknown subcommand: #{subcommand}\n#{USAGE}")
    end
  end

  private def self.describe(ex : Exception) : {Int32, String}
    case ex
    when UsageError                                            then {EX_USAGE, "error: #{ex.message}"}
    when Bootstrap::ConfigError, CRE::Persistence::SchemaError then {EX_CONFIG, "configuration error: #{ex.message}"}
    when Commands::Check::NoResult                             then {EX_CONFIG, "error: #{ex.message}"}
    else                                                            {1, "error: #{CRE.explain(ex)}"}
    end
  end
end
