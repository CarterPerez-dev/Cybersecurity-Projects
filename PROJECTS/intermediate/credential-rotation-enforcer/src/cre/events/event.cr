# ===================
# ©AngelaMos | 2026
# event.cr
#
# Base class of the events on the bus
#
# notifies? tells a notifier whether it may report the event. One without
# channels is for every notifier. The audit log does not ask. An event may wait
# in a queue, so whoever reports it takes occurred_at for its time.
#
# Connects to:
#   credential_events.cr, system_events.cr - the events themselves
#   policy.cr - has the channels
#   log_notifier.cr, telegram_subscriber.cr - ask notifies?
#   audit_subscriber.cr, state.cr - date what they record with occurred_at
#   event_bus.cr - hands the events to its subscribers
# ===================

require "../policy/policy"

module CRE::Events
  abstract class Event
    getter occurred_at : Time = Time.utc

    @channels = [] of Policy::Channel

    def notifies?(channel : Policy::Channel) : Bool
      @channels.empty? || @channels.includes?(channel)
    end
  end
end
