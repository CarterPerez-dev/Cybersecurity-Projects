# ===================
# ©AngelaMos | 2026
# stop_signal.cr
# ===================

module CRE::Cli
  class StopSignal
    # Ctrl+C sends INT, systemd and docker stop send TERM. HUP must not be in here, although it comes
    # when an SSH connection breaks: 'nohup cre run' would stop then.
    SIGNALS  = {Signal::INT, Signal::TERM}
    DEFERRED = {Signal::INT, Signal::TERM, Signal::HUP}

    # Runs the block to its end even if a signal arrives meanwhile, and calls on_signal when one does.
    # The handlers are gone by then, so that a second signal ends the process at once.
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

    # From version 1.22 on, Crystal ends a program that writes something nobody reads any more. In
    # 'cre rotate ... | tee log', Ctrl+C ends tee first, and that would be in the middle of a rotation.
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

    # Returns when a signal arrives, or when the limit is over. The handlers are gone by then, so that
    # a second signal ends a shutdown that hangs.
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
