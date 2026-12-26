# ===================
# ©AngelaMos | 2026
# telegram_bot.cr
# ===================

require "json"
require "log"
require "./telegram"
require "../engine/event_bus"
require "../engine/rotation_worker"
require "../persistence/persistence"

module CRE::Notifiers
  # TelegramBot does long-polling getUpdates and dispatches commands to
  # operator handlers. Two ACL tiers:
  #   - viewer  : read-only commands (/status, /queue, /history, /alerts, /help)
  #   - operator: viewer + mutating commands (/rotate)
  #
  # Authorization is by chat_id; not strictly authentication but adequate for a
  # single-tenant deployment where the bot token + chat IDs live in env vars.
  class TelegramBot
    Log = ::Log.for("cre.telegram_bot")

    HISTORY_SIZE = 10

    # HISTORY_SIZE alerts have to fit into Telegram::MESSAGE_LIMIT.
    ALERT_LENGTH = 300

    # Has to be the event type under which AuditSubscriber records an alert.
    ALERT_RECORD = "alert.raised"

    @running : Bool
    @last_offset : Int64
    @username : String?

    def initialize(
      @bus : Engine::EventBus,
      @telegram : Telegram,
      @persistence : Persistence::Persistence,
      @worker : Engine::RotationWorker,
      @viewer_chats : Array(Int64),
      @operator_chats : Array(Int64),
    )
      @running = false
      @last_offset = 0_i64
    end

    def start : Nil
      @running = true
      spawn(name: "telegram-bot") do
        while @running
          begin
            poll_once
          rescue ex
            Log.error(exception: ex) { "telegram bot poll failed" }
            sleep 1.second
          end
        end
      end
    end

    def stop : Nil
      @running = false
    end

    def authorized_viewer?(chat_id : Int64) : Bool
      @viewer_chats.includes?(chat_id) || @operator_chats.includes?(chat_id)
    end

    def authorized_operator?(chat_id : Int64) : Bool
      @operator_chats.includes?(chat_id)
    end

    def handle_command(chat_id : Int64, text : String) : String
      return "unauthorized" unless authorized_viewer?(chat_id)
      command, _, argument = text.strip.partition(/\s+/)
      name = command.lchop('/').partition('@').first
      case name
      when "status"   then status_message
      when "queue"    then queue_message
      when "alerts"   then alerts_message
      when "help", "" then help_message
      when "rotate"   then handle_rotate(chat_id, argument)
      when "history"  then history_message(argument)
      else
        "unknown command: /#{name} (try /help)"
      end
    end

    # Asks for the bot's own name before it takes any update, so that no command is lost when that
    # fails.
    def poll_once : Nil
      username = (@username ||= @telegram.username)
      updates = @telegram.get_updates(offset: @last_offset == 0 ? nil : @last_offset, timeout: 5)
      updates.each do |u|
        @last_offset = u.update_id + 1
        chat_id = u.chat_id
        text = u.text
        next if chat_id.nil? || text.nil? || !text.starts_with?('/') || for_another_bot?(text, username)
        @telegram.send_message(chat_id, reply_to(chat_id, text)) rescue nil
      end
    end

    # In a group, '/status@other_bot' is meant for other_bot only, but an administrator gets it too.
    private def for_another_bot?(text : String, username : String) : Bool
      _, at, addressee = text.split.first.partition('@')
      !at.empty? && addressee.compare(username, case_insensitive: true) != 0
    end

    private def reply_to(chat_id : Int64, text : String) : String
      handle_command(chat_id, text)
    rescue ex
      Log.error(exception: ex) { "telegram command failed: #{text}" }
      "#{text.split.first} failed; the daemon log has the error"
    end

    private def status_message : String
      total = @persistence.credentials.all.size
      in_flight = @persistence.rotations.in_flight.size
      "● live\nCredentials: #{total}\nIn-flight rotations: #{in_flight}"
    end

    private def queue_message : String
      in_flight = @persistence.rotations.in_flight
      return "queue empty" if in_flight.empty?
      lines = in_flight.first(10).map { |r| "- #{r.rotator_kind} #{r.credential_id} [#{r.state}]" }
      "Active queue (#{in_flight.size}):\n#{lines.join('\n')}"
    end

    private def alerts_message : String
      entries = @persistence.audit.of_type(ALERT_RECORD, HISTORY_SIZE).reverse
      return "no alerts in the audit log" if entries.empty?
      lines = entries.map do |e|
        alert = JSON.parse(e.payload)["payload"]
        "- #{e.occurred_at.to_rfc3339} #{alert["severity"]}: #{alert["message"].as_s[0, ALERT_LENGTH]}"
      end
      "Last alerts:\n#{lines.join('\n')}"
    end

    private def help_message : String
      <<-MD
      Available commands:
        /status            - quick health summary
        /queue             - active rotations
        /history <id>      - last events for a credential
        /alerts            - last alerts
        /rotate <id>       - force rotation (operator)
      MD
    end

    private def handle_rotate(chat_id : Int64, argument : String) : String
      return "operator-only command" unless authorized_operator?(chat_id)
      with_credential("rotate", argument) do |cred|
        @worker.ensure_rotatable(cred)
        @bus.publish Events::RotationScheduled.new(cred.id, "manual", Events::Origin.new("telegram:#{chat_id}"))
        "rotation scheduled for #{cred.id}"
      end
    rescue ex : Engine::RotationRefused | Engine::RotationInFlight
      "not rotated: #{ex.message}"
    end

    private def history_message(argument : String) : String
      with_credential("history", argument) do |cred|
        entries = @persistence.audit.for_target(cred.id, HISTORY_SIZE).reverse
        next "no audit entries for #{cred.id}" if entries.empty?
        lines = entries.map { |e| "- #{e.occurred_at.to_rfc3339}: #{e.event_type}" }
        "Last events for #{cred.name}:\n#{lines.join('\n')}"
      end
    end

    private def with_credential(command : String, id : String, & : Domain::Credential -> String) : String
      return "usage: /#{command} <credential-id>" if id.empty?
      uuid = UUID.new(id) rescue nil
      return "invalid credential id" if uuid.nil?
      cred = @persistence.credentials.find(uuid)
      cred ? yield(cred) : "credential not found"
    end
  end
end
