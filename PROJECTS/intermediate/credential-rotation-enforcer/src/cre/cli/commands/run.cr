# ===================
# ©AngelaMos | 2026
# run.cr
#
# 'cre run', the daemon without a screen
#
# The log goes to stdout. A signal stops the daemon once the rotation that is
# running has finished. Exit code 2 means that the audit log did not get
# everything.
#
# Connects to:
#   daemon.cr - does the work
#   stop_signal.cr - waits for the signal
#   bootstrap.cr - has the tick interval and sends the log to stdout
#   cli.cr - runs it
# ===================

require "../arguments"
require "../bootstrap"
require "../daemon"
require "../stop_signal"

module CRE::Cli::Commands
  class Run
    def execute(argv : Array(String), io : IO) : Int32
      db_flag = nil
      interval = nil
      wanted = Arguments.parse(argv, io, "Usage: cre run [options]") do |parser|
        parser.on("--db=URL", Bootstrap::DB_OPTION_HELP) { |u| db_flag = u }
        parser.on("--interval=SECONDS", Bootstrap::INTERVAL_OPTION_HELP) { |i| interval = Arguments.whole_number("--interval", i, from: 1) }
      end
      return 0 unless wanted

      Bootstrap.log_to(STDOUT)
      daemon = Daemon.new(db_flag, Bootstrap.tick_interval(interval), io)
      stop_signal = StopSignal.new
      daemon.start
      daemon.describe
      stop_signal.wait
      daemon.stop ? 0 : 2
    end
  end
end
