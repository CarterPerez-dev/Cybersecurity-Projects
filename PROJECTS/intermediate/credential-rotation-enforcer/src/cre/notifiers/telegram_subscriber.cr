# ===================
# ©AngelaMos | 2026
# telegram_subscriber.cr
#
# Sends violations, alerts and failed rotations to the Telegram chats
#
# A bot may send 20 messages a minute to a group, and one evaluation can find
# hundreds of violations. So everything within PAUSE shares one message, the
# most urgent first, and the last line counts what did not fit. One fiber takes
# the events and another one sends, because the bus may wait for the first.
#
# Connects to:
#   telegram.cr - sends the messages
#   event_bus.cr - hands over the events
#   bootstrap.cr - creates it for all chats, viewers and operators
#   daemon.cr - starts it and stops it
# ===================

require "log"
require "./telegram"
require "../engine/event_bus"
require "../events/credential_events"
require "../events/system_events"

module CRE::Notifiers
  class TelegramSubscriber
    Log = ::Log.for("cre.telegram_subscriber")

    PAUSE = 3.seconds

    STOP_LIMIT = 5.seconds

    NOTICE_LIMIT = 1000

    @ch : ::Channel(Events::Event)?
    @finished : ::Channel(Nil)
    @waiting : Array(Events::Event)

    def initialize(@bus : Engine::EventBus, @telegram : Telegram, @viewer_chats : Array(Int64), @notify_on_success : Bool = false, @pause : Time::Span = PAUSE)
      @finished = ::Channel(Nil).new
      @sending = Mutex.new
      @waiting = [] of Events::Event
    end

    def start : Nil
      events = @bus.subscribe(buffer: 32, overflow: Engine::EventBus::Overflow::Block) do |ev|
        ev.notifies?(Policy::Channel::Telegram) && !format(ev).nil?
      end
      @ch = events
      spawn(name: "telegram-sub") do
        while event = events.receive?
          @waiting << event
          send_after_pause if @waiting.size == 1
        end
        send_waiting
        @finished.close
      end
    end

    def stop(limit : Time::Span = STOP_LIMIT) : Nil
      @ch.try do |ch|
        ch.close
        select
        when @finished.receive?
        when timeout(limit)
        end
      end
    end

    private def send_after_pause : Nil
      spawn(name: "telegram-send") do
        sleep @pause
        send_waiting
      end
    end

    private def send_waiting : Nil
      @sending.synchronize do
        next if @waiting.empty?
        events, @waiting = @waiting, [] of Events::Event
        message = compose(events)
        @viewer_chats.each do |chat|
          @telegram.send_message(chat, message)
        rescue ex
          Log.warn(exception: ex) { "telegram send failed for chat=#{chat}" }
        end
      end
    end

    private def compose(events : Array(Events::Event)) : String
      urgent, others = events.partition { |ev| urgent?(ev) }
      notices = (urgent + others).compact_map { |ev| format(ev).try(&.byte_slice(0, NOTICE_LIMIT).scrub) }
      room = Telegram::MESSAGE_LIMIT - omission(notices.size).bytesize
      lines = notices.take_while { |notice| (room -= notice.bytesize + 1) >= 0 }
      lines << omission(notices.size - lines.size) if lines.size < notices.size
      lines.join('\n')
    end

    private def omission(count : Int32) : String
      "... and #{count} more notices; 'cre check' lists every violation"
    end

    private def urgent?(ev : Events::Event) : Bool
      case ev
      when Events::RotationFailed then true
      when Events::AlertRaised    then ev.severity.critical?
      else                             false
      end
    end

    private def format(ev : Events::Event) : String?
      case ev
      when Events::RotationFailed
        "! Rotation FAILED for credential #{ev.credential_id} (rotation #{ev.rotation_id}): #{ev.reason}"
      when Events::PolicyViolation
        "⚠ Policy violation: '#{ev.policy_name}' on #{ev.credential_id} (#{ev.reason})"
      when Events::AlertRaised
        sev = case ev.severity
              in Events::Severity::Critical then "!"
              in Events::Severity::Warn     then "⚠"
              in Events::Severity::Info     then "ℹ"
              end
        "#{sev} #{ev.message}"
      when Events::RotationCompleted
        @notify_on_success ? "✓ Rotation completed for credential #{ev.credential_id}" : nil
      end
    end
  end
end
