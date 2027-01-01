# ===================
# ©AngelaMos | 2026
# fake_github_spec.cr
#
# Tests that the two emulators of the token API give the same answers
#
# The Docker demo runs against app.py, and the other specs against FakeGithub.
# This one starts app.py with python3, without Docker, and has the same
# conversation with both. Without python3, or with one that is older than
# OLDEST_PYTHON, that part is pending.
#
# Tests:
#   /user answers to a token that was issued and not deleted since, no other
#   Creating, deleting and deleting again give the statuses of a real API
#   The end date of a token is as many days ahead as the request says
#
# Connects to:
#   app.py - the emulator of the Docker demo
#   fake_github.cr - the one of the specs
#   client.cr (github) - sends such requests
# ===================

require "webmock"
require "../../spec_helper"
require "../../support/daemon"
require "../../support/fake_github"
require "../../../src/cre/http/retry"

WebMock.allow_net_connect = false

private LIFETIME      = 30
private OLDEST_PYTHON = {3, 10}

private record Conversation, answers : Array(String), ends_at : Time

private def python? : Bool
  return false unless Process.find_executable("python3")
  Process.run("python3", ["-c", "import sys; sys.exit(sys.version_info < (#{OLDEST_PYTHON.join(", ")}))"]).success?
end

private def with_emulator(& : String ->) : Nil
  pending!("needs python3 #{OLDEST_PYTHON.join('.')} or newer") unless python?
  process = Process.new("python3", ["docker/fake-github/app.py"], env: {"HOST" => "127.0.0.1", "PORT" => "0"}, output: :pipe)
  process.output.read_timeout = DaemonSpec::PATIENCE
  port = process.output.gets.to_s[/\d+\z/]
  WebMock.allow_net_connect = true
  yield "http://127.0.0.1:#{port}"
ensure
  WebMock.allow_net_connect = false
  process.try(&.terminate)
  process.try(&.wait)
end

private def talk_to(api : String) : Conversation
  answers = [] of String
  ask = ->(question : String, method : String, path : String, token : String, body : String) do
    response = CRE::Http.request(method, "#{api}#{path}", HTTP::Headers{"Authorization" => "Bearer #{token}"}, body, attempts: 1)
    fields = response.body.empty? ? {} of String => JSON::Any : JSON.parse(response.body).as_h
    answers << "#{question}: #{response.status_code} #{fields.keys.sort!.join(", ")}".strip
    fields
  end

  tokens = "/user/personal-access-tokens"
  ask.call("a token that nobody has issued", "GET", "/user", "ghp_made_up", "")
  created = ask.call("a new token", "POST", tokens, "admin", {name: "bot", scopes: ["repo"], expires_in_days: LIFETIME}.to_json)
  ask.call("who it belongs to", "GET", "/user", created["token"].as_s, "")
  ask.call("deleting it", "DELETE", "#{tokens}/#{created["id"]}", "admin", "")
  ask.call("who it belongs to now", "GET", "/user", created["token"].as_s, "")
  ask.call("deleting it again", "DELETE", "#{tokens}/#{created["id"]}", "admin", "")
  Conversation.new(answers, Time.parse_rfc3339(created["expires_at"].as_s))
end

private def should_be_a_token_api(conversation : Conversation) : Nil
  conversation.answers.should eq [
    "a token that nobody has issued: 401 message",
    "a new token: 201 expires_at, id, token",
    "who it belongs to: 200 id, login",
    "deleting it: 204",
    "who it belongs to now: 401 message",
    "deleting it again: 404 message",
  ]
  conversation.ends_at.should be_close(Time.utc + LIFETIME.days, 1.hour)
end

describe "the token API" do
  before_each { WebMock.reset }

  it "is what the specs rotate against" do
    FakeGithub.new
    should_be_a_token_api(talk_to(FakeGithub::API_BASE))
  end

  it "is what the Docker demo rotates against" do
    with_emulator { |address| should_be_a_token_api(talk_to(address)) }
  end

  it "answers the health check of the Docker demo" do
    with_emulator { |address| HTTP::Client.get("#{address}/").status_code.should eq 200 }
  end
end
