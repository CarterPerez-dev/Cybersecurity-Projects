# ===================
# ©AngelaMos | 2026
# stop_signal.cr
#
# Lets cre finish its work when a signal asks it to stop
#
# Ctrl+C sends INT, systemd and docker stop send TERM, and a terminal that
# closes sends HUP. A daemon waits for the first of them, and 'cre rotate'
# finishes its rotation inside defer. One request can arrive as two signals:
# timeout sends TERM twice, and when an ssh connection breaks, the shell and the
# kernel send a HUP each. So everything within ONE_REQUEST counts once. After
# that INT and TERM have their default effect, and a second Ctrl+C ends the
# process at once. HUP does not, because nobody repeats it on purpose. If it was
# ignored when cre started, as under nohup, it stays ignored. Crystal calls a
# handler a moment after its signal has arrived, and if there is none by then,
# Crystal ends the process with exit code 1, as if the rotation had failed. So
# the handlers stay after the work is done, and the default effect comes from
# LibC.signal: Signal#reset would take the handler away as well.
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
    REPEATABLE  = {Signal::INT, Signal::TERM}
    ONE_REQUEST = 100.milliseconds

    def self.defer(on_signal : ->, & : -> T) : T forall T
      stop_signal = new
      spawn(name: "stop-signal") do
        stop_signal.wait
        on_signal.call
      end
      yield
    end

    def initialize
      @open_until_asked = Channel(Nil).new
      caught = ignored?(Signal::HUP) ? REPEATABLE : {*REPEATABLE, Signal::HUP}
      caught.each(&.trap { ask })
    end

    def wait(limit : Time::Span? = nil) : Nil
      return @open_until_asked.receive? if limit.nil?
      select
      when @open_until_asked.receive?
      when timeout(limit)
      end
    end

    private def ask : Nil
      first = @open_until_asked.close
      return unless first
      sleep ONE_REQUEST
      REPEATABLE.each { |signal| LibC.signal(signal, LibC::SIG_DFL) }
    end

    private def ignored?(signal : Signal) : Bool
      LibC.sigaction(signal, nil, out action)
      action.sa_sigaction.pointer == LibC::SIG_IGN.pointer
    end
  end
end
