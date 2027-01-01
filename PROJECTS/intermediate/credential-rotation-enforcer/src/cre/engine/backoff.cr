# ===================
# ©AngelaMos | 2026
# backoff.cr
#
# Pause after a failed rotation, for each credential on its own
#
# Starts at one minute and doubles with every failure, up to six hours. The
# policies ask for a rotation on every tick, and an attempt has side effects:
# on AWS it stores another version of the secret, on Vault it creates another
# login. The pauses are kept in memory, so a restart ends all of them.
#
# Connects to:
#   rotation_worker.cr - drops a policy's request while the pause is active
# ===================

require "uuid"

module CRE::Engine
  class Backoff
    FIRST_DELAY   = 1.minute
    LONGEST_DELAY = 6.hours

    private record Pause, delay : Time::Span, ends_at : Time::Instant

    @pauses = {} of UUID => Pause

    def failed(id : UUID, now : Time::Instant = Time.instant) : Time::Span
      previous = @pauses[id]?
      delay = previous ? {previous.delay * 2, LONGEST_DELAY}.min : FIRST_DELAY
      @pauses[id] = Pause.new(delay, now + delay)
      delay
    end

    def succeeded(id : UUID) : Nil
      @pauses.delete(id)
    end

    def active?(id : UUID, now : Time::Instant = Time.instant) : Bool
      pause = @pauses[id]?
      !pause.nil? && now < pause.ends_at
    end
  end
end
