# ===================
# ©AngelaMos | 2026
# watch.cr
# ===================

require "../bootstrap"
require "../daemon"
require "../stop_signal"
require "../../tui/tui"

module CRE::Cli::Commands
  class Watch
    DEFAULT_LOG_PATH = "cre-watch.log"
    LOG_PERMISSIONS  = 0o600

    def execute(argv : Array(String), io : IO) : Int32
      _help_requested = false
      db_flag = nil
      interval = Bootstrap.tick_seconds
      log_path = DEFAULT_LOG_PATH

      OptionParser.parse(argv) do |parser|
        parser.banner = "Usage: cre watch [options]"
        parser.on("--db=URL", Bootstrap::DB_OPTION_HELP) { |u| db_flag = u }
        parser.on("--interval=SECONDS", "scheduler tick interval") { |i| interval = i.to_i }
        parser.on("--log=PATH", "file for the log lines, which would spoil the screen (default: ./#{DEFAULT_LOG_PATH})") { |p| log_path = p }
        parser.on("-h", "--help", "show this help") { _help_requested = true; io.puts parser }
      end
      return 0 if _help_requested

      log_to(log_path)
      daemon = Daemon.new(db_flag, interval.seconds, io)
      state = CRE::Tui::State.new(kek_version: Bootstrap.kek_version)
      snapshotter = CRE::Tui::Snapshotter.new(state, daemon.persistence)
      tui = CRE::Tui::Tui.new(daemon.bus, state, io)
      stop_signal = StopSignal.new

      daemon.describe
      io.puts "log: #{log_path}"

      # The audit subscriber ends the process from a fiber of its own when it cannot write.
      at_exit do |status|
        tui.stop
        io.puts "cre ended because of an error, see #{log_path}" unless status.zero?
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
      # Without a fiber in between, so that the last lines are there even when the process ends at once.
      Bootstrap.log_to(File.open(path, "a", LOG_PERMISSIONS), :sync)
    rescue ex : File::Error
      raise Bootstrap::ConfigError.new("cannot write the log: #{ex.message}; name another file with --log")
    end
  end
end
