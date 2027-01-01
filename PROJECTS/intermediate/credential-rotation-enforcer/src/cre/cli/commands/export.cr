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
#   control_mapping.cr - has the frameworks that --framework can name
#   bootstrap.cr - reads the signing key and opens the database
#   cli.cr - runs it
# ===================

require "../arguments"
require "../bootstrap"
require "../../compliance/bundle"

module CRE::Cli::Commands
  class Export
    FRAMEWORKS = CRE::Compliance::ControlMapping.frameworks.join('|')

    def execute(argv : Array(String), io : IO) : Int32
      framework = "soc2"
      out_path = "evidence.zip"
      db_flag = nil
      allow_unsigned = false
      wanted = Arguments.parse(argv, io, "Usage: cre export --framework=<name> --out=<file>") do |parser|
        parser.on("--framework=NAME", FRAMEWORKS) { |f| framework = known_framework(f) }
        parser.on("--out=PATH", "output zip path") { |p| out_path = p }
        parser.on("--db=URL", Bootstrap::DB_OPTION_HELP) { |u| db_flag = u }
        parser.on("--allow-unsigned", "write a bundle that nobody can trace back to this log") { allow_unsigned = true }
      end
      return 0 unless wanted

      signer = Bootstrap.signer
      if signer.nil? && !allow_unsigned
        raise Bootstrap::ConfigError.new("#{Bootstrap::SIGNING_KEY_VAR} is required to sign the bundle; without a signature anyone could have written it (--allow-unsigned exports it anyway)")
      end

      bundle = Bootstrap.with_existing_database(db_flag) do |persist|
        raise "audit log is empty, so there is no evidence to export" if persist.audit.count == 0
        CRE::Compliance::Bundle.new(persist, framework, signer)
      end

      if signer && !bundle.sealed?
        io.puts "warning: no batch of this log was ever sealed, so 'cre verify-bundle' will reject the bundle; a daemon that has #{Bootstrap::SIGNING_KEY_VAR} seals one when it starts"
      end
      bundle.write(out_path)
      io.puts "evidence bundle written to #{out_path}"
      0
    end

    private def known_framework(name : String) : String
      framework = name.downcase
      raise UsageError.new("unknown framework: #{name} (valid: #{FRAMEWORKS})") unless CRE::Compliance::ControlMapping.frameworks.includes?(framework)
      framework
    end
  end
end
