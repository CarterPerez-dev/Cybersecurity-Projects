# ===================
# ©AngelaMos | 2026
# event.cr
#
# Base class of the events on the bus
#
# notifies? tells a notifier whether it may report the event. One without
# channels is for every notifier. The audit log does not ask, and the entry that
# it writes gets an id and a time of its own.
#
# Connects to:
#   credential_events.cr, system_events.cr - the events themselves
#   policy.cr - has the channels
#   log_notifier.cr, telegram_subscriber.cr - ask notifies?
#   event_bus.cr - hands the events to its subscribers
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
