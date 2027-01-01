# ===================
# ©AngelaMos | 2026
# fake_telegram.cr
#
# Stand-in for the Telegram Bot API, with one chat and waiting messages
#
# The texts passed to new are the updates that the bot finds. When none is left,
# getUpdates takes 10 milliseconds, like a long poll, so that a bot that asks
# again and again lets other fibers run.
#
# Key exports:
#   FakeTelegram - sent has the text of every message that cre sent
#   refusals= - how many of the next messages are refused with 403
#   TOKEN, API, CHAT - the token, the address and the chat of the stand-in
#
# Connects to:
#   telegram.cr - sends the requests that WebMock answers here
#   telegram_bot_spec.cr, telegram_spec.cr, daemon_spec.cr - use it
# ===================

require "json"
require "webmock"

class FakeTelegram
  TOKEN = "FAKE"
  API   = "https://api.telegram.org/bot#{TOKEN}"
  CHAT  = 100_i64

  getter sent = [] of String
  setter refusals = 0

  def self.new(*messages : String)
    new(messages.to_a)
  end

  def initialize(messages : Array(String) = [] of String)
    updates = messages.map_with_index(1) { |text, id| {update_id: id, message: {message_id: id, chat: {id: CHAT}, text: text}} }
    WebMock.stub(:post, "#{API}/getMe").to_return { |_request| respond({id: 1, is_bot: true, username: "cre_bot"}) }
    WebMock.stub(:post, "#{API}/getUpdates").to_return do |request|
      offset = JSON.parse(request.body.to_s)["offset"]?.try(&.as_i) || 1
      waiting = updates.select(&.[:update_id].>=(offset))
      sleep 10.milliseconds if waiting.empty?
      respond(waiting)
    end
    WebMock.stub(:post, "#{API}/sendMessage").to_return do |request|
      next refuse if @refusals > 0
      @sent << JSON.parse(request.body.to_s)["text"].as_s
      respond({message_id: 1})
    end
  end

  private def refuse : HTTP::Client::Response
    @refusals -= 1
    HTTP::Client::Response.new(403, body: {ok: false, description: "bot was blocked"}.to_json)
  end

  private def respond(result) : HTTP::Client::Response
    HTTP::Client::Response.new(200, body: {ok: true, result: result}.to_json)
  end
end
