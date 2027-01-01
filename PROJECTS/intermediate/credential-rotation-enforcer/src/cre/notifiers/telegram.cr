# ===================
# ©AngelaMos | 2026
# telegram.cr
#
# Client for the three methods of the Telegram Bot API that cre uses
#
# Telegram wants the bot token in every URL, so no URL may be logged, and an
# error text has **** in its place. A request without an answer is sent again,
# so a message can arrive twice. The timeout of get_updates has to be shorter
# than CRE_HTTP_READ_TIMEOUT_S, or a poll without news ends as an error.
#
# Key exports:
#   Telegram - username, send_message and get_updates
#   MESSAGE_LIMIT - how long a message may be
#   TelegramError - any status from 300 on
#
# Connects to:
#   retry.cr - sends the requests
#   telegram_bot.cr - reads commands and answers them
#   telegram_subscriber.cr - sends notices
#   bootstrap.cr - creates it from TELEGRAM_TOKEN
# ===================

require "http/client"
require "json"
require "log"
require "../http/retry"

module CRE::Notifiers
  class Telegram
    Log           = ::Log.for("cre.telegram")
    DEFAULT_API   = "https://api.telegram.org"
    MESSAGE_LIMIT = 4096

    class TelegramError < Exception
      getter status : Int32

      def initialize(message : String, @status : Int32)
        super(message)
      end
    end

    record Update,
      update_id : Int64,
      message_id : Int64?,
      chat_id : Int64?,
      text : String?

    def initialize(@token : String, @api_base : String = DEFAULT_API)
    end

    def username : String
      call("getMe", "{}")["result"]["username"].as_s
    end

    def send_message(chat_id : Int64, text : String, parse_mode : String? = nil) : Nil
      payload = {"chat_id" => chat_id, "text" => text} of String => String | Int64
      payload["parse_mode"] = parse_mode if parse_mode
      call("sendMessage", payload.to_json)
    end

    def get_updates(offset : Int64? = nil, timeout : Int32 = 30) : Array(Update)
      h = {"timeout" => timeout} of String => String | Int64 | Int32
      h["offset"] = offset if offset
      json = call("getUpdates", h.to_json)
      results = json["result"].as_a
      results.map do |entry|
        msg = entry["message"]?
        Update.new(
          update_id: entry["update_id"].as_i64,
          message_id: msg.try(&.["message_id"]?.try(&.as_i64)),
          chat_id: msg.try(&.["chat"]?.try(&.["id"]?.try(&.as_i64))),
          text: msg.try(&.["text"]?.try(&.as_s)),
        )
      end
    end

    private def call(method : String, body : String) : JSON::Any
      url = "#{@api_base}/bot#{@token}/#{method}"
      headers = HTTP::Headers{"Content-Type" => "application/json"}
      response = CRE::Http.request("POST", url, headers, body, label: "telegram.#{method}")
      unless response.status_code < 300
        raise TelegramError.new("telegram #{method} #{response.status_code}: #{redact(response.body[0, 200]?)}", response.status_code)
      end
      JSON.parse(response.body)
    end

    private def redact(text : String?) : String?
      return if text.nil?
      text.gsub(@token, "****")
    end
  end
end
