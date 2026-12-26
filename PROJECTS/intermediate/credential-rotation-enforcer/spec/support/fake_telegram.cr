# ===================
# ©AngelaMos | 2026
# fake_telegram.cr
# ===================

require "json"
require "webmock"

class FakeTelegram
  TOKEN = "FAKE"
  API   = "https://api.telegram.org/bot#{TOKEN}"
  CHAT  = 100_i64

  getter sent = [] of String

  def self.new(*messages : String)
    new(messages.to_a)
  end

  def initialize(messages : Array(String) = [] of String)
    updates = messages.map_with_index(1) { |text, id| {update_id: id, message: {message_id: id, chat: {id: CHAT}, text: text}} }
    WebMock.stub(:post, "#{API}/getMe").to_return { |_request| respond({id: 1, is_bot: true, username: "cre_bot"}) }
    WebMock.stub(:post, "#{API}/getUpdates").to_return do |request|
      offset = JSON.parse(request.body.to_s)["offset"]?.try(&.as_i) || 1
      waiting = updates.select(&.[:update_id].>=(offset))
      # Telegram keeps the bot waiting then, too. Without a pause it would ask again and again, and
      # no other fiber would get a turn.
      sleep 10.milliseconds if waiting.empty?
      respond(waiting)
    end
    WebMock.stub(:post, "#{API}/sendMessage").to_return do |request|
      @sent << JSON.parse(request.body.to_s)["text"].as_s
      respond({message_id: 1})
    end
  end

  private def respond(result) : HTTP::Client::Response
    HTTP::Client::Response.new(200, body: {ok: true, result: result}.to_json)
  end
end
