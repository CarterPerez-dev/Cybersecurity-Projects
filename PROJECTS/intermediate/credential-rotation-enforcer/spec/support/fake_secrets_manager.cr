# ===================
# ©AngelaMos | 2026
# fake_secrets_manager.cr
#
# Stand-in for AWS Secrets Manager, with versions and staging labels
#
# Labels have to follow the rules that AWS gives for UpdateSecretVersionStage: a
# label sits on one version, moving it takes the version that has it now, and
# moving AWSCURRENT leaves AWSPREVIOUS behind. Only the three calls of the
# rotator have an answer, any other one raises.
#
# Key exports:
#   FakeSecretsManager - values by version, stages by label
#   protected_stages - labels that the caller is not allowed to move
#   put - stores a value from outside, as a person could during a rotation
#   FakeSecretsManager.credential - a credential for the secret
#
# Connects to:
#   secrets_client.cr - sends the requests that WebMock answers here
#   aws_secrets_spec.cr, rotation_orchestrator_spec.cr - rotate against it
# ===================

require "json"
require "webmock"

class FakeSecretsManager
  ENDPOINT = "https://secretsmanager.us-east-1.amazonaws.com/"
  ARN      = "arn:aws:secretsmanager:us-east-1:123456789012:secret:my-token-prod"

  getter values : Hash(String, String)
  getter stages = {"AWSCURRENT" => "version-1"}
  getter protected_stages = [] of String

  def initialize(current : String)
    @values = {"version-1" => current}
    WebMock.stub(:post, ENDPOINT).to_return do |request|
      body = JSON.parse(request.body.to_s)
      case request.headers["X-Amz-Target"]
      when "secretsmanager.PutSecretValue"           then put(body["SecretString"].as_s, body["VersionStages"][0].as_s)
      when "secretsmanager.GetSecretValue"           then get(body)
      when "secretsmanager.UpdateSecretVersionStage" then move(body)
      else                                                raise "unexpected call #{request.headers["X-Amz-Target"]}"
      end
    end
  end

  def self.credential(tags = {} of String => String) : CRE::Domain::Credential
    CRE::Domain::Credential.new(
      id: UUID.random, external_id: ARN, kind: :aws_secretsmgr, name: "my-token-prod",
      tags: {"secret_arn" => ARN}.merge(tags),
    )
  end

  def value_at(stage : String) : String?
    @stages[stage]?.try { |version| @values[version] }
  end

  def put(value : String, stage : String = "AWSCURRENT") : HTTP::Client::Response
    version = "version-#{@values.size + 1}"
    @values[version] = value
    @stages[stage] = version
    respond(200, {VersionId: version})
  end

  private def get(body : JSON::Any) : HTTP::Client::Response
    version = body["VersionId"]?.try(&.as_s) || @stages[body["VersionStage"]?.try(&.as_s) || "AWSCURRENT"]
    respond(200, {VersionId: version, SecretString: @values[version]})
  end

  private def move(body : JSON::Any) : HTTP::Client::Response
    stage = body["VersionStage"].as_s
    return respond(400, {__type: "AccessDeniedException"}) if @protected_stages.includes?(stage)
    from, to = body["RemoveFromVersionId"]?.try(&.as_s), body["MoveToVersionId"]?.try(&.as_s)
    holder = @stages[stage]?
    return respond(400, {__type: "InvalidParameterException"}) if holder && holder != to && holder != from

    if to
      @stages["AWSPREVIOUS"] = holder if holder && stage == "AWSCURRENT"
      @stages[stage] = to
    else
      @stages.delete(stage)
    end
    respond(200, {Name: "secret"})
  end

  private def respond(status : Int32, body) : HTTP::Client::Response
    HTTP::Client::Response.new(status, body: body.to_json)
  end
end
