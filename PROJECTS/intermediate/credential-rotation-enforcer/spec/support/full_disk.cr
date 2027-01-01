# ===================
# ©AngelaMos | 2026
# full_disk.cr
# ===================

require "c/sys/resource"

lib LibC
  RLIMIT_FSIZE = 1

  fun setrlimit(resource : Int, rlim : Rlimit*) : Int
end

module FullDisk
  def self.simulate(& : ->) : Nil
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
