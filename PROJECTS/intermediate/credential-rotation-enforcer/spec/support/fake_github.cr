# ===================
# ©AngelaMos | 2026
# fake_github.cr
#
# Stand-in for the token API that the GitHub rotator calls
#
# GitHub has no API that creates personal access tokens, so the rotator only
# runs against the emulator in docker/fake-github. This class keeps the live
# tokens in a hash and gives the same answers as the emulator, or the specs
# would rotate against an API that nobody has.
#
# Key exports:
#   FakeGithub - live has the tokens, protected_tokens refuse to be deleted
#   FakeGithub.credential - a credential whose old token has the id 12345
#
# Connects to:
#   client.cr (github) - sends the requests that WebMock answers here
#   app.py - the emulator
#   fake_github_spec.cr - compares the answers of the two
#   github_pat_spec.cr, rotation_orchestrator_spec.cr - rotate against it
# ===================

require "json"
require "webmock"

class FakeGithub
  API_BASE = "http://github.test"
  TOKENS   = "#{API_BASE}/user/personal-access-tokens"

  getter live : Hash(Int64, String)
  getter protected_tokens = [] of Int64

  def initialize(@live = {12345_i64 => "ghp_original"})
    @next_id = 100_000_i64
    WebMock.stub(:post, TOKENS).to_return do |request|
      @next_id += 1
      @live[@next_id] = "ghp_#{@next_id}"
      ends_at = Time.utc + JSON.parse(request.body.to_s)["expires_in_days"].as_i.days
      respond(201, {id: @next_id, token: @live[@next_id], expires_at: ends_at.to_rfc3339})
    end
    WebMock.stub(:get, "#{API_BASE}/user").to_return do |request|
      token = request.headers["Authorization"].lchop("Bearer ")
      @live.has_value?(token) ? respond(200, {login: "fake-bot", id: 1}) : respond(401, {message: "Bad credentials"})
    end
    WebMock.stub(:delete, /\A#{Regex.escape(TOKENS)}\/\d+\z/).to_return do |request|
      id = request.path.split('/').last.to_i64
      next respond(403, {message: "Forbidden"}) if @protected_tokens.includes?(id)
      @live.delete(id) ? HTTP::Client::Response.new(204) : respond(404, {message: "Not Found"})
    end
  end

  def self.credential(tags = {} of String => String) : CRE::Domain::Credential
    CRE::Domain::Credential.new(
      id: UUID.random, external_id: "deploy-bot", kind: :github_pat, name: "deploy-bot",
      tags: {"name" => "deploy-bot", "scopes" => %(["repo"]), "old_pat_id" => "12345"}.merge(tags),
    )
  end

  private def respond(status : Int32, body) : HTTP::Client::Response
    HTTP::Client::Response.new(status, body: body.to_json)
  end
end
