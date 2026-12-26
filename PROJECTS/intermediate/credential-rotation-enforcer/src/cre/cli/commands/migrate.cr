# ===================
# ©AngelaMos | 2026
# migrate.cr
# ===================

require "../bootstrap"

module CRE::Cli::Commands
  class Migrate
    def execute(argv : Array(String), io : IO) : Int32
      _help_requested = false
      db_flag = nil

      OptionParser.parse(argv) do |parser|
        parser.banner = "Usage: cre migrate [--db=URL]"
        parser.on("--db=URL", Bootstrap::DB_OPTION_HELP) { |u| db_flag = u }
        parser.on("-h", "--help", "show this help") { _help_requested = true; io.puts parser }
      end
      return 0 if _help_requested

      url = Bootstrap.database_url(db_flag)
      persist = Bootstrap.build_persistence(url)
      persist.migrate!
      io.puts "schema is up to date: #{Bootstrap.redact_db_url(url)}"
      0
    ensure
      persist.try(&.close)
    end
  end
end
