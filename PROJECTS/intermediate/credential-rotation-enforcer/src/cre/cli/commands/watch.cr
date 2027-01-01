# ===================
# ©AngelaMos | 2026
# watch.cr
#
# 'cre watch', the daemon with a live screen
#
# Log lines would spoil the screen, so they go to a file. No fiber stands in
# between, so that the last lines are there even if the process ends at once.
# The audit subscriber ends it like that, from a fiber of its own, when it
# cannot write, which is why at_exit gives the terminal back as well.
#
# Connects to:
#   daemon.cr - does the work, the same as for 'cre run'
#   tui.cr, state.cr, snapshotter.cr - draw the screen and keep its numbers
#   stop_signal.cr - waits for the signal that ends it
#   bootstrap.cr - sends the log to the file
#   best_effort_output.cr - prints what stands around the screen
#   cli.cr - runs it
# ===================

require "../arguments"
require "../best_effort_output"
require "../bootstrap"
require "../daemon"
require "../stop_signal"
require "../../tui/tui"

module CRE::Cli::Commands
  class Watch
    DEFAULT_LOG_PATH = "cre-watch.log"
    LOG_PERMISSIONS  = 0o600

    def execute(argv : Array(String), io : IO) : Int32
      db_flag = nil
      interval = nil
      log_path = DEFAULT_LOG_PATH
      wanted = Arguments.parse(argv, io, "Usage: cre watch [options]") do |parser|
        parser.on("--db=URL", Bootstrap::DB_OPTION_HELP) { |u| db_flag = u }
        parser.on("--interval=SECONDS", Bootstrap::INTERVAL_OPTION_HELP) { |i| interval = Arguments.whole_number("--interval", i, from: 1) }
        parser.on("--log=PATH", "file for the log lines, which would spoil the screen (default: ./#{DEFAULT_LOG_PATH})") { |p| log_path = p }
      end
      return 0 unless wanted

      log_to(log_path)
      daemon = Daemon.new(db_flag, Bootstrap.tick_interval(interval), io)
      state = CRE::Tui::State.new(kek_version: Bootstrap.kek_version)
      snapshotter = CRE::Tui::Snapshotter.new(state, daemon.persistence)
      tui = CRE::Tui::Tui.new(daemon.bus, state, io)
      stop_signal = StopSignal.new

      around_the_screen = BestEffortOutput.new(io)
      daemon.describe
      around_the_screen.puts "log: #{log_path}"

      at_exit do |status|
        tui.stop
        around_the_screen.puts "cre ended because of an error, see #{log_path}" unless status.zero?
      end
      tui.start
      begin
        snapshotter.start
        daemon.start
        stop_signal.wait
      ensure
        snapshotter.stop
        tui.stop
      end
      daemon.stop ? 0 : 2
    end

    private def log_to(path : String) : Nil
      Bootstrap.log_to(File.open(path, "a", LOG_PERMISSIONS), :sync)
    rescue ex : File::Error
      raise Bootstrap::ConfigError.new("cannot write the log: #{ex.message}; name another file with --log")
    end
  end
end
