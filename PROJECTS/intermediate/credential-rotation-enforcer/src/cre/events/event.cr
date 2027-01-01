# ===================
# ©AngelaMos | 2026
# event.cr
# ===================

require "uuid"
require "../policy/policy"

module CRE::Events
  abstract class Event
    getter id : UUID = UUID.random
    getter occurred_at : Time = Time.utc

    @channels = [] of Policy::Channel

    def notifies?(channel : Policy::Channel) : Bool
      @channels.empty? || @channels.includes?(channel)
    end
  end
end
