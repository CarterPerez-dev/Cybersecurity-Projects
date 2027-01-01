# ===================
# ©AngelaMos | 2026
# export.cr
#
# 'cre export', which writes the audit log as a signed ZIP for auditors
#
# It needs CRE_SIGNING_KEY_HEX, because anybody could have written an unsigned
# bundle; --allow-unsigned writes one anyway. An empty log gives exit code 1
# and no file. If no batch was ever sealed, a signed bundle comes with a
# warning, because 'cre verify-bundle' will reject it.
#
# Connects to:
#   bundle.cr - puts the ZIP together and signs it
#   bootstrap.cr - reads the signing key and opens the database
#   cli.cr - runs it
# ===================

require "../bootstrap"
require "../../compliance/bundle"

module CRE::Cli::Commands
  class Export
    def execute(argv : Array(String), io : IO) : Int32
      _help_requested = false
      framework = "soc2"
      out_path = "evidence.zip"
      db_flag = nil
      allow_unsigned = false

      OptionParser.parse(argv) do |parser|
        parser.banner = "Usage: cre export --framework=<name> --out=<file>"
        parser.on("--framework=NAME", "soc2|pci_dss|iso27001|hipaa") { |f| framework = f }
        parser.on("--out=PATH", "output zip path") { |p| out_path = p }
        parser.on("--db=URL", Bootstrap::DB_OPTION_HELP) { |u| db_flag = u }
        parser.on("--allow-unsigned", "write a bundle that nobody can trace back to this log") { allow_unsigned = true }
        parser.on("-h", "--help", "show this help") { _help_requested = true; io.puts parser }
      end
      return 0 if _help_requested

      signer = Bootstrap.signer
      if signer.nil? && !allow_unsigned
        raise Bootstrap::ConfigError.new("#{Bootstrap::SIGNING_KEY_VAR} is required to sign the bundle; without a signature anyone could have written it (--allow-unsigned exports it anyway)")
      end

      Bootstrap.with_existing_database(db_flag) do |persist|
        if persist.audit.count == 0
          io.puts "audit log is empty, so there is no evidence to export"
          return 1
        end
        if signer && persist.audit.last_batch.nil?
          io.puts "warning: no batch of this log was ever sealed, so 'cre verify-bundle' will reject the bundle; a daemon that has #{Bootstrap::SIGNING_KEY_VAR} seals one when it starts"
        end
        CRE::Compliance::Bundle.new(persist, framework, signer).write(out_path)
      end

      io.puts "evidence bundle written to #{out_path}"
      0
    end
  end
end
