# ===================
# ©AngelaMos | 2026
# github_pat_spec.cr
#
# Tests for the GitHub token rotator
#
# Tests:
#   The four steps create a token, try it out and delete the old one
#   When the API rejects the new token, verify raises its answer
#   No token is issued for a lifetime that is no number of days
#   A rollback deletes the new token
#   The new token goes to the configured API and never to api.github.com
#   A token that is gone counts as deleted, any other error does not
#
# Connects to:
#   github_pat.cr - the code under test
#   fake_github.cr - the configured API in one of the tests
# ===================

require "../../spec_helper"
require "webmock"
require "../../support/fake_github"
require "../../../src/cre/rotators/github_pat"

WebMock.allow_net_connect = false

private def github_credential(old_pat_id : String = "111")
  CRE::Domain::Credential.new(
    id: UUID.random,
    external_id: "deploy-bot",
    kind: CRE::Domain::CredentialKind::GithubPat,
    name: "deploy-bot",
    tags: {
      "name"            => "deploy-bot",
      "scopes"          => %(["repo","read:org"]),
      "old_pat_id"      => old_pat_id,
      "expires_in_days" => "90",
    } of String => String,
  )
end

private def gh_client
  CRE::Github::Client.new(token: "ghp_admin")
end

describe CRE::Rotators::GithubPatRotator do
  before_each { WebMock.reset }

  it "executes the full 4-step contract" do
    cred = github_credential

    WebMock.stub(:post, "https://api.github.com/user/personal-access-tokens")
      .to_return(body: %({"id":99999,"token":"ghp_new","expires_at":"2026-07-01T00:00:00Z"}))

    rotator = CRE::Rotators::GithubPatRotator.new(gh_client)
    rotator.can_rotate?(cred).should be_true

    new_secret = rotator.generate(cred)
    new_secret.metadata["new_pat_id"].should eq "99999"
    new_secret.metadata["old_pat_id"].should eq "111"
    String.new(new_secret.plaintext).should eq "ghp_new"

    rotator.apply(cred, new_secret)

    WebMock.stub(:get, "https://api.github.com/user")
      .with(headers: {"Authorization" => "Bearer ghp_new"})
      .to_return(body: %({"login":"deploy-bot"}))
    rotator.verify(cred, new_secret).should be_true

    deleted_old = false
    WebMock.stub(:delete, "https://api.github.com/user/personal-access-tokens/111")
      .to_return { |_| deleted_old = true; HTTP::Client::Response.new(200, body: "{}") }
    rotator.commit(cred, new_secret)
    deleted_old.should be_true
  end

  it "passes on what the API says when the new token does not work" do
    cred = github_credential
    WebMock.stub(:get, "https://api.github.com/user")
      .to_return(status: 401, body: %({"message":"bad"}))
    rotator = CRE::Rotators::GithubPatRotator.new(gh_client)
    s = CRE::Domain::NewSecret.new(
      plaintext: "ghp_bad".to_slice,
      metadata: {"new_pat_id" => "1", "old_pat_id" => "0"},
    )
    expect_raises(CRE::Github::GithubError, %(HTTP 401 {"message":"bad"})) { rotator.verify(cred, s) }
  end

  {"0", "-1", "soon", ""}.each do |lifetime|
    it "issues no token when expires_in_days is '#{lifetime}'" do
      github = FakeGithub.new
      rotator = CRE::Rotators::GithubPatRotator.new(CRE::Github::Client.new(token: "admin", api_base: FakeGithub::API_BASE))

      expect_raises(CRE::Rotators::RotatorError, "'expires_in_days'") do
        rotator.generate(FakeGithub.credential({"expires_in_days" => lifetime}))
      end

      github.live.size.should eq 1
    end
  end

  it "rollback_apply deletes the new PAT" do
    cred = github_credential
    rotator = CRE::Rotators::GithubPatRotator.new(gh_client)
    s = CRE::Domain::NewSecret.new(
      plaintext: "ghp_new".to_slice,
      metadata: {"new_pat_id" => "888"},
    )
    deleted = false
    WebMock.stub(:delete, "https://api.github.com/user/personal-access-tokens/888")
      .to_return { |_| deleted = true; HTTP::Client::Response.new(200, body: "{}") }
    rotator.rollback_apply(cred, s)
    deleted.should be_true
  end

  it "sends the new token to the configured API only" do
    FakeGithub.new
    leaked = [] of String
    WebMock.stub(:any, /\Ahttps:\/\/api\.github\.com/).to_return do |request|
      leaked << request.headers["Authorization"]
      HTTP::Client::Response.new(200, body: %({"login":"bot"}))
    end
    rotator = CRE::Rotators::GithubPatRotator.new(CRE::Github::Client.new(token: "admin", api_base: FakeGithub::API_BASE))
    cred = FakeGithub.credential

    rotator.verify(cred, rotator.generate(cred)).should be_true
    leaked.should be_empty
  end

  it "takes a token that is gone as deleted, the new one of a rollback too, and any other error as a failure" do
    rotator = CRE::Rotators::GithubPatRotator.new(gh_client)
    s = CRE::Domain::NewSecret.new(plaintext: "ghp_new".to_slice, metadata: {"new_pat_id" => "333", "old_pat_id" => "111,222"})
    status = 404
    asked_for = [] of String
    WebMock.stub(:delete, /personal-access-tokens/).to_return do |request|
      asked_for << request.path.split('/').last
      HTTP::Client::Response.new(status)
    end

    rotator.commit(github_credential, s)
    rotator.rollback_apply(github_credential, s)
    asked_for.should eq ["111", "222", "333"]
    status = 403
    expect_raises(CRE::Github::GithubError) { rotator.commit(github_credential, s) }
    expect_raises(CRE::Github::GithubError) { rotator.rollback_apply(github_credential, s) }
  end
end
