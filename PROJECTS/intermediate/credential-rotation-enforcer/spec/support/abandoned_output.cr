# ===================
# ©AngelaMos | 2026
# abandoned_output.cr
#
# Output whose reader leaves after some lines, as in 'cre run | head -1'
#
# Every write after that raises IO::Error, as it does with a closed pipe. lost
# keeps what nobody got, so a spec can still wait for what cre wanted to say.
#
# Connects to:
#   cli_spec.cr, stop_signal_spec.cr - run commands with it
# ===================

class AbandonedOutput < IO::Memory
  getter lost = IO::Memory.new

  def initialize(@lines_read : Int32 = 0)
    super()
  end

  def write(slice : Bytes) : Nil
    return super if to_s.count('\n') < @lines_read
    @lost.write(slice)
    raise IO::Error.new("Error writing file: Broken pipe")
  end
end
