# ===================
# ©AngelaMos | 2026
# fake_secrets_manager.cr
# ===================

require "json"
require "webmock"

# Has to follow the rules that the UpdateSecretVersionStage reference gives for staging labels: a
# label sits on one version, moving it needs the version it sits on now, and moving AWSCURRENT leaves
# AWSPREVIOUS behind.
class FakeSecretsManager
  ENDPOINT = "https://secretsmanager.us-east-1.amazonaws.com/"

  getter values : Hash(String, String)
  getter stages = {"AWSCURRENT" => "version-1"}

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
