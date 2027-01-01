# ===================
# ©AngelaMos | 2026
# full_disk.cr
#
# Makes every write to a file fail, as if the disk were full
#
# FullDisk.simulate sets the file size limit of the process to 0 while its block
# runs. SIGXFSZ has to be ignored for that time, or the first write would end
# the process. The error is "File too large", not "No space left on device".
#
# Connects to:
#   staged_file_spec.cr, env_file_spec.cr, delivery_spec.cr - replace a file
#   bootstrap_spec.cr - writes to a log
#   check_spec.cr - writes the result of a check
# ===================

require "c/sys/resource"

lib LibC
  RLIMIT_FSIZE = 1

  fun setrlimit(resource : Int, rlim : Rlimit*) : Int
end

module FullDisk
  def self.simulate(& : -> T) : T forall T
    LibC.getrlimit(LibC::RLIMIT_FSIZE, out limit)
    none = limit
    none.rlim_cur = 0
    Signal::XFSZ.ignore
    LibC.setrlimit(LibC::RLIMIT_FSIZE, pointerof(none))
    begin
      yield
    ensure
      LibC.setrlimit(LibC::RLIMIT_FSIZE, pointerof(limit))
      Signal::XFSZ.reset
    end
  end
end
