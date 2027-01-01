# ===================
# ©AngelaMos | 2026
# aws_secrets_spec.cr
#
# Tests for the AWS Secrets Manager rotator
#
# Tests:
#   The four steps move AWSCURRENT to a new value and keep the old one
#   In a JSON secret only the field named by json_key changes
#   A JSON secret that does not fit json_key is refused, and nothing is stored
#   So is a value_length below 16
#   A value that somebody stored during the rotation is not overwritten
#   A rollback takes the AWSPENDING label away again, or fails
#   A commit succeeds even if that label stays
#
# Connects to:
#   aws_secrets.cr - the code under test
#   fake_secrets_manager.cr - answers in the place of AWS
# ===================

require "log/spec"
require "../../spec_helper"
require "webmock"
require "../../support/fake_secrets_manager"
require "../../../src/cre/rotators/aws_secrets"

WebMock.allow_net_connect = false

private def aws_credential(tags = {} of String => String) : CRE::Domain::Credential
  FakeSecretsManager.credential({"value_length" => "16"}.merge(tags))
end

private def fresh_client : CRE::Aws::SecretsManagerClient
  CRE::Aws::SecretsManagerClient.new(
    access_key_id: "AKID",
    secret_access_key: "secret",
    region: "us-east-1",
  )
end

describe CRE::Rotators::AwsSecretsRotator do
  before_each { WebMock.reset }

  it "executes the full 4-step contract" do
    cred = aws_credential
    secret = FakeSecretsManager.new("old-value")
    rotator = CRE::Rotators::AwsSecretsRotator.new(fresh_client)
    rotator.can_rotate?(cred).should be_true

    new_secret = rotator.generate(cred)
    new_secret.metadata["version_id"].should eq "version-2"
    new_secret.metadata["secret_arn"].should eq cred.tag("secret_arn")
    secret.value_at("AWSCURRENT").should eq "old-value"

    rotator.apply(cred, new_secret)
    rotator.verify(cred, new_secret).should be_true
    rotator.commit(cred, new_secret)

    secret.value_at("AWSCURRENT").should eq String.new(new_secret.plaintext)
    secret.value_at("AWSPREVIOUS").should eq "old-value"
    secret.value_at("AWSPENDING").should be_nil
  end

  it "replaces only the json_key field of a JSON secret" do
    original = {"username" => "app", "token" => "old", "host" => "api.internal", "port" => 8443}
    secret = FakeSecretsManager.new(original.to_json)
    cred = aws_credential({"json_key" => "token"})
    rotator = CRE::Rotators::AwsSecretsRotator.new(fresh_client)

    new_secret = rotator.generate(cred)
    rotator.verify(cred, new_secret).should be_true
    rotator.commit(cred, new_secret)

    current = JSON.parse(secret.value_at("AWSCURRENT").not_nil!).as_h
    current.keys.should eq original.keys
    current["token"].should_not eq "old"
    current.reject("token").should eq JSON.parse(original.reject("token").to_json).as_h
  end

  {
    "no json_key says which field to replace" => { {} of String => String, %({"username":"app","password":"p"}) },
    "json_key names a field it does not have" => { {"json_key" => "token"}, %({"username":"app","password":"p"}) },
    "the JSON is not an object"               => { {"json_key" => "token"}, %(["a","b"]) },
    "the JSON is broken"                      => { {"json_key" => "token"}, %({"username":) },
  }.each do |reason, (tags, value)|
    it "leaves a JSON secret untouched when #{reason}" do
      secret = FakeSecretsManager.new(value)
      expect_raises(CRE::Rotators::RotatorError) do
        CRE::Rotators::AwsSecretsRotator.new(fresh_client).generate(aws_credential(tags))
      end
      secret.values.values.should eq [value]
    end
  end

  it "does not overwrite a value that somebody stored during the rotation" do
    secret = FakeSecretsManager.new("old-value")
    cred = aws_credential
    rotator = CRE::Rotators::AwsSecretsRotator.new(fresh_client)
    new_secret = rotator.generate(cred)
    secret.put("set by hand")

    expect_raises(CRE::Aws::AwsApiError) { rotator.commit(cred, new_secret) }
    secret.value_at("AWSCURRENT").should eq "set by hand"
  end

  it "verify returns false on retrieved-value mismatch" do
    cred = aws_credential
    WebMock.stub(:post, "https://secretsmanager.us-east-1.amazonaws.com/")
      .with(headers: {"X-Amz-Target" => "secretsmanager.GetSecretValue"})
      .to_return(body: %({"VersionId":"v","SecretString":"different"}))

    rotator = CRE::Rotators::AwsSecretsRotator.new(fresh_client)
    s = CRE::Domain::NewSecret.new(
      plaintext: "expected".to_slice,
      metadata: {"version_id" => "v", "secret_arn" => cred.tag("secret_arn").not_nil!},
    )
    rotator.verify(cred, s).should be_false
  end

  it "rollback_apply takes the AWSPENDING label off the new version and leaves the current one in use" do
    cred = aws_credential
    secret = FakeSecretsManager.new("old-value")
    rotator = CRE::Rotators::AwsSecretsRotator.new(fresh_client)
    new_secret = rotator.generate(cred)
    secret.stages.should eq({"AWSCURRENT" => "version-1", "AWSPENDING" => "version-2"})

    rotator.rollback_apply(cred, new_secret)

    secret.stages.should eq({"AWSCURRENT" => "version-1"})
  end

  describe "when AWS does not take the label AWSPENDING off the new version" do
    it "fails the rollback, because the new version can still be found" do
      secret = FakeSecretsManager.new("old-value")
      rotator = CRE::Rotators::AwsSecretsRotator.new(fresh_client)
      new_secret = rotator.generate(aws_credential)
      secret.protected_stages << "AWSPENDING"

      expect_raises(CRE::Aws::AwsApiError, "AccessDeniedException") { rotator.rollback_apply(aws_credential, new_secret) }
    end

    it "warns after a commit that has worked" do
      secret = FakeSecretsManager.new("old-value")
      rotator = CRE::Rotators::AwsSecretsRotator.new(fresh_client)
      new_secret = rotator.generate(aws_credential)
      secret.protected_stages << "AWSPENDING"

      logged = Log.capture("cre.aws_secrets") { rotator.commit(aws_credential, new_secret) }

      logged.check(:warn, /version-2 .* still has the label AWSPENDING/)
      secret.stages["AWSCURRENT"].should eq "version-2"
    end
  end

  {"0", "15", "-32", "long", ""}.each do |length|
    it "stores no value of #{length.inspect} random bytes" do
      secret = FakeSecretsManager.new("old-value")

      expect_raises(CRE::Rotators::RotatorError, "'value_length' tag has to be a whole number from 16 on") do
        CRE::Rotators::AwsSecretsRotator.new(fresh_client).generate(aws_credential({"value_length" => length}))
      end

      secret.values.size.should eq 1
    end
  end

  it "passes on what AWS says when it cannot read the new value" do
    WebMock.stub(:post, FakeSecretsManager::ENDPOINT).to_return(status: 400, body: %({"__type":"AccessDeniedException"}))
    s = CRE::Domain::NewSecret.new("new".to_slice, {"version_id" => "v", "secret_arn" => "arn"})

    expect_raises(CRE::Aws::AwsApiError, "AccessDeniedException") do
      CRE::Rotators::AwsSecretsRotator.new(fresh_client).verify(aws_credential, s)
    end
  end

  it "can_rotate? returns false without secret_arn tag" do
    bad = CRE::Domain::Credential.new(
      id: UUID.random, external_id: "x",
      kind: CRE::Domain::CredentialKind::AwsSecretsmgr,
      name: "x", tags: {} of String => String,
    )
    CRE::Rotators::AwsSecretsRotator.new(fresh_client).can_rotate?(bad).should be_false
  end
end
