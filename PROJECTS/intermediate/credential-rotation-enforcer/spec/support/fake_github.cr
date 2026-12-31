# ===================
# ©AngelaMos | 2026
# fake_github.cr
#
# Stand-in for the token API that the GitHub rotator calls
#
# GitHub has no API that creates personal access tokens, so the rotator only
# runs against the emulator in docker/fake-github. This class has the same three
# endpoints and keeps the live tokens in a hash. /user answers to a live token
# only, and deleting one that is gone gives 404.
#
# Key exports:
#   FakeGithub - live has the tokens, protected_tokens refuse to be deleted
#   FakeGithub.credential - a credential whose old token has the id 12345
#
# Connects to:
#   client.cr (github) - sends the requests that WebMock answers here
#   app.py - the emulator with the same endpoints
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
    WebMock.stub(:post, TOKENS).to_return do |_request|
      @next_id += 1
      @live[@next_id] = "ghp_#{@next_id}"
      HTTP::Client::Response.new(201, body: {id: @next_id, token: @live[@next_id]}.to_json)
    end
    WebMock.stub(:get, "#{API_BASE}/user").to_return do |request|
      token = request.headers["Authorization"].lchop("Bearer ")
      @live.has_value?(token) ? HTTP::Client::Response.new(200, body: %({"login":"bot"})) : HTTP::Client::Response.new(401)
    end
    WebMock.stub(:delete, /\A#{Regex.escape(TOKENS)}\/\d+\z/).to_return do |request|
      id = request.path.split('/').last.to_i64
      next HTTP::Client::Response.new(403) if @protected_tokens.includes?(id)
      HTTP::Client::Response.new(@live.delete(id) ? 204 : 404)
    end
  end

  def self.credential(tags = {} of String => String) : CRE::Domain::Credential
    CRE::Domain::Credential.new(
      id: UUID.random, external_id: "deploy-bot", kind: :github_pat, name: "deploy-bot",
      tags: {"name" => "deploy-bot", "scopes" => %(["repo"]), "old_pat_id" => "12345"}.merge(tags),
    )
  end
end
