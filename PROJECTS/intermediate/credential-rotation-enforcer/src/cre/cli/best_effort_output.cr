# ===================
# ©AngelaMos | 2026
# best_effort_output.cr
#
# Output of a command that has to finish, whoever still reads what it says
#
# What cannot be written is lost, and nobody hears of it. Ctrl+C also ends the
# tee in 'cre rotate ID | tee log', and a rotation must neither stop half-way
# nor count as failed because of that. From 1.22 on, Crystal ends a program that
# writes what nobody reads any more, so the output behind this one gets that
# turned off. It is not for a command whose output is its result, such as
# 'cre secret show': on a full disk, that one has to fail.
#
# Connects to:
#   rotate.cr, daemon.cr, watch.cr - tell with it what they do
#   cli.cr - prints errors with it, so that the exit code is always right
# ===================

module CRE::Cli
  class BestEffortOutput < IO
    def initialize(@io : IO)
      {% if IO::FileDescriptor.has_method?("exit_on_broken_pipe=") %}
        @io.as?(IO::FileDescriptor).try(&.exit_on_broken_pipe=(false))
      {% end %}
    end

    def read(slice : Bytes) : NoReturn
      raise IO::Error.new("this output cannot be read")
    end

    def write(slice : Bytes) : Nil
      @io.write(slice)
    rescue IO::Error
    end

    def flush : Nil
      @io.flush
    rescue IO::Error
    end
  end
end
