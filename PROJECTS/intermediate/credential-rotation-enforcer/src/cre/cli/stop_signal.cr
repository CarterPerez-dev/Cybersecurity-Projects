# ===================
# ©AngelaMos | 2026
# stop_signal.cr
#
# Lets cre finish its work when a signal asks it to stop
#
# A daemon waits for INT or TERM, and 'cre rotate' finishes its rotation inside
# defer. The handlers are gone after the first signal, so that a second one
# ends the process at once. HUP must stay out of SIGNALS, or 'nohup cre run'
# would stop when its terminal closes. From 1.22 on, Crystal ends a program
# that writes what nobody reads any more, and Ctrl+C also ends the tee in
# 'cre rotate ID | tee log', so outlive_readers turns that off.
#
# Key exports:
#   StopSignal - wait returns at the first signal or when its limit is over
#   StopSignal.defer - runs a block to its end and reports a signal meanwhile
#
# Connects to:
#   run.cr, watch.cr, tui_demo.cr (demo) - wait for the signal
#   rotate.cr - runs the rotation inside defer
# ===================

module CRE::Cli
  class StopSignal
    SIGNALS  = {Signal::INT, Signal::TERM}
    DEFERRED = {Signal::INT, Signal::TERM, Signal::HUP}

    def self.defer(on_signal : ->, & : -> T) : T forall T
      outlive_readers
      DEFERRED.each do |signal|
        signal.trap do
          DEFERRED.each(&.reset)
          on_signal.call
        end
      end
      yield
    ensure
      DEFERRED.each(&.reset)
    end

    protected def self.outlive_readers : Nil
      {% if IO::FileDescriptor.has_method?("exit_on_broken_pipe=") %}
        STDOUT.exit_on_broken_pipe = false
        STDERR.exit_on_broken_pipe = false
      {% end %}
    end

    def initialize
      StopSignal.outlive_readers
      @received = Channel(Nil).new(SIGNALS.size)
      SIGNALS.each(&.trap { @received.send(nil) })
    end

    def wait(limit : Time::Span? = nil) : Nil
      return @received.receive if limit.nil?
      select
      when @received.receive
      when timeout(limit)
      end
    ensure
      SIGNALS.each(&.reset)
    end
  end
end
