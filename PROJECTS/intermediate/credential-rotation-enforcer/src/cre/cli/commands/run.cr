# ===================
# ©AngelaMos | 2026
# run.cr
#
# 'cre run', the daemon without a screen
#
# The log goes to stdout. INT or TERM stops the daemon once the rotation that is
# running has finished. Exit code 2 means that the audit log did not get
# everything.
#
# Connects to:
#   daemon.cr - does the work
#   stop_signal.cr - waits for INT or TERM
#   bootstrap.cr - has the tick interval and sends the log to stdout
#   cli.cr - runs it
# ===================

require "../bootstrap"
require "../daemon"
require "../stop_signal"

module CRE::Cli::Commands
  class Run
    def execute(argv : Array(String), io : IO) : Int32
      _help_requested = false
      db_flag = nil
      interval = Bootstrap.tick_seconds

      OptionParser.parse(argv) do |parser|
        parser.banner = "Usage: cre run [options]"
        parser.on("--db=URL", Bootstrap::DB_OPTION_HELP) { |u| db_flag = u }
        parser.on("--interval=SECONDS", "scheduler tick interval") { |i| interval = i.to_i }
        parser.on("-h", "--help", "show this help") { _help_requested = true; io.puts parser }
      end
      return 0 if _help_requested

      Bootstrap.log_to(STDOUT)
      daemon = Daemon.new(db_flag, interval.seconds, io)
      stop_signal = StopSignal.new
      daemon.start
      daemon.describe
      stop_signal.wait
      daemon.stop ? 0 : 2
    end
  end
end
