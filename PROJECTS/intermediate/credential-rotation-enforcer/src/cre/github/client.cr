# ===================
# ©AngelaMos | 2026
# client.cr
#
# Client for a token API that only an emulator of GitHub has
#
# GitHub has no API that creates a personal access token. create_pat and
# delete_pat call paths that only docker/fake-github knows, so whoever uses them
# has to pass its address as api_base. create_pat sends its request only once,
# because every one creates another token.
#
# Key exports:
#   Client - create_pat, delete_pat, and me for the account of a token
#   Token - the id, the value and the end date of a new token
#   GithubError - any status from 300 on
#
# Connects to:
#   app.py - the emulator
#   retry.cr - sends the requests
#   github_pat.cr - rotates a token with them
#   bootstrap.cr - creates it only if GITHUB_API_BASE is set
# ===================

require "http/client"
require "json"
require "../http/retry"

module CRE::Github
  class GithubError < Exception
    getter status : Int32

    def initialize(message : String, @status : Int32)
      super(message)
    end
  end

  class Client
    record Token, id : Int64, token_value : String, expires_at : String?

    DEFAULT_API           = "https://api.github.com"
    DEFAULT_LIFETIME_DAYS = 90

    getter api_base : String

    def initialize(@token : String, @api_base : String = DEFAULT_API)
    end

    def me : JSON::Any
      get("/user")
    end

    def create_pat(name : String, scopes : Array(String), expires_in_days : Int32 = DEFAULT_LIFETIME_DAYS) : Token
      payload = {
        "name"            => name,
        "expires_in_days" => expires_in_days,
        "scopes"          => scopes,
      }.to_json
      json = post("/user/personal-access-tokens", payload)
      Token.new(
        id: json["id"].as_i64,
        token_value: json["token"].as_s,
        expires_at: json["expires_at"]?.try(&.as_s),
      )
    end

    def delete_pat(token_id : Int64) : Nil
      delete("/user/personal-access-tokens/#{token_id}")
    end

    private def get(path : String) : JSON::Any
      response = CRE::Http.request("GET", url(path), headers, label: "github.GET#{path}")
      raise GithubError.new("github GET #{path}: HTTP #{response.status_code} #{response.body[0, 200]?}", response.status_code) unless response.status_code < 300
      JSON.parse(response.body)
    end

    private def post(path : String, body : String) : JSON::Any
      response = CRE::Http.request("POST", url(path), headers, body, label: "github.POST#{path}", attempts: 1)
      raise GithubError.new("github POST #{path}: HTTP #{response.status_code} #{response.body[0, 200]?}", response.status_code) unless response.status_code < 300
      JSON.parse(response.body)
    end

    private def delete(path : String) : Nil
      response = CRE::Http.request("DELETE", url(path), headers, label: "github.DELETE#{path}")
      raise GithubError.new("github DELETE #{path}: HTTP #{response.status_code} #{response.body[0, 200]?}", response.status_code) unless response.status_code < 300
    end

    private def headers : HTTP::Headers
      HTTP::Headers{
        "Authorization"        => "Bearer #{@token}",
        "Accept"               => "application/vnd.github+json",
        "X-GitHub-Api-Version" => "2022-11-28",
        "Content-Type"         => "application/json",
      }
    end

    private def url(path : String) : String
      "#{@api_base}#{path}"
    end
  end
end
