# ===================
# ©AngelaMos | 2026
# github_pat.cr
#
# Replaces a token that an emulator of the GitHub API has issued
#
# GitHub has no API that creates a personal access token, so this only shows the
# four steps on an API that does. The tags name and scopes are required, scopes
# as a JSON list. verify asks who the new token belongs to, which the API only
# answers for one that works. commit deletes the tokens whose ids are in
# old_pat_id. Each rotation puts the id of its own token there and keeps the
# ones that it could not delete. A token that is gone counts as deleted, because
# the answer to the first request may have got lost.
#
# Connects to:
#   client.cr (github) - has the requests to that API
#   rotator.cr - the contract of the four steps
#   rotation_orchestrator.cr - delivers the token and stores next_tags
#   bootstrap.cr - registers it only if GITHUB_API_BASE is set
# ===================

require "json"
require "../github/client"
require "./rotator"

module CRE::Rotators
  class GithubPatRotator < Rotator
    def initialize(@client : Github::Client)
    end

    def kind : Symbol
      :github_pat
    end

    def can_rotate?(c : Domain::Credential) : Bool
      c.kind.github_pat? && !c.tag("name").nil? && !c.tag("scopes").nil?
    end

    def generate(c : Domain::Credential) : Domain::NewSecret
      raise RotatorError.new("missing 'name' or 'scopes' tag") unless can_rotate?(c)
      scopes = Array(String).from_json(c.tag("scopes").not_nil!)
      expires_in_days = whole_number_in(c, "expires_in_days", Github::Client::DEFAULT_LIFETIME_DAYS, from: 1)

      new_token = @client.create_pat(c.tag("name").not_nil!, scopes, expires_in_days)

      Domain::NewSecret.new(
        plaintext: new_token.token_value.to_slice,
        metadata: {
          "new_pat_id" => new_token.id.to_s,
          "old_pat_id" => c.tag("old_pat_id") || "",
          "expires_at" => new_token.expires_at || "",
        },
      )
    end

    def apply(c : Domain::Credential, s : Domain::NewSecret) : Nil
      _ = {c, s}
    end

    def verify(c : Domain::Credential, s : Domain::NewSecret) : Bool
      _ = c
      probe = Github::Client.new(String.new(s.plaintext), @client.api_base)
      probe.me
      true
    end

    def commit(c : Domain::Credential, s : Domain::NewSecret) : Nil
      _ = c
      old_pats(s).each { |id| delete(id) }
    end

    def needs_delivery? : Bool
      true
    end

    def next_tags(s : Domain::NewSecret, committed : Bool) : Hash(String, String)
      still_valid = committed ? [] of String : old_pats(s)
      {"old_pat_id" => (still_valid << s.metadata["new_pat_id"]).join(',')}
    end

    def rollback_apply(c : Domain::Credential, s : Domain::NewSecret) : Nil
      _ = c
      new_id = s.metadata["new_pat_id"]?
      return if new_id.nil? || new_id.empty?
      delete(new_id)
    end

    private def delete(id : String) : Nil
      @client.delete_pat(id.to_i64)
    rescue ex : Github::GithubError
      raise ex unless ex.status == 404
    end

    private def old_pats(s : Domain::NewSecret) : Array(String)
      (s.metadata["old_pat_id"]? || "").split(',', remove_empty: true)
    end
  end
end
