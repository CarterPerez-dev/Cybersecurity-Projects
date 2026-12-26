# ===================
# ©AngelaMos | 2026
# cli.cr
# ===================

require "option_parser"
require "../explain"
require "../version"
require "./bootstrap"
require "./output"
require "./commands"

module CRE::Cli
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

  def self.dispatch(argv : Array(String), io : IO = STDOUT) : Int32
    if argv.empty? || %w[--help -h help].includes?(argv.first)
      io.puts USAGE
      return argv.empty? ? 64 : 0 # 64 = EX_USAGE
    end

    subcommand = argv.shift
    case subcommand
    when "version"
      io.puts CRE::VERSION
      0
    when "run"           then Commands::Run.new.execute(argv, io)
    when "watch"         then Commands::Watch.new.execute(argv, io)
    when "check"         then Commands::Check.new.execute(argv, io)
    when "rotate"        then Commands::Rotate.new.execute(argv, io)
    when "secret"        then Commands::Secret.new.execute(argv, io)
    when "policy"        then Commands::Policy.new.execute(argv, io)
    when "export"        then Commands::Export.new.execute(argv, io)
    when "audit"         then Commands::Audit.new.execute(argv, io)
    when "verify-bundle" then Commands::VerifyBundle.new.execute(argv, io)
    when "migrate"       then Commands::Migrate.new.execute(argv, io)
    when "demo"          then Commands::Demo.new.execute(argv, io)
    when "tui-demo"      then Commands::TuiDemo.new.execute(argv, io)
    else
      io.puts "unknown subcommand: #{subcommand}"
      io.puts USAGE
      64
    end
  rescue ex : OptionParser::InvalidOption | OptionParser::MissingOption
    io.puts "error: #{ex.message}"
    64
  rescue ex : Bootstrap::ConfigError | CRE::Persistence::SchemaError
    io.puts "configuration error: #{ex.message}"
    78 # EX_CONFIG
  rescue ex
    io.puts "error: #{CRE.explain(ex)}"
    1
  end
end
