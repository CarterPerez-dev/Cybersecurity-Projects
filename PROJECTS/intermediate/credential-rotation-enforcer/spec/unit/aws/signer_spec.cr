# ===================
# ©AngelaMos | 2026
# signer_spec.cr
#
# Tests for the headers that the AWS signer adds to a request
#
# The exact value of a signature is tested in signer_aws_vector_spec.cr.
#
# Tests:
#   The same request at the same time gets the same signature
#   Authorization, the date, the hash of the body and Host are well formed
#   Another body gives another signature
#   A session token is sent and signed
#   The order of the parameters in the URL makes no difference
#   Host names the port unless it is the usual one
#
# Connects to:
#   signer.cr - the code under test
# ===================

require "../../spec_helper"
require "../../../src/cre/aws/signer"

describe CRE::Aws::SigV4 do
  it "signs a request idempotently for the same time" do
    signer = CRE::Aws::SigV4.new(
      access_key_id: "AKIDEXAMPLE",
      secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
      region: "us-east-1",
      service: "secretsmanager",
    )

    headers1 = HTTP::Headers{"Content-Type" => "application/x-amz-json-1.1"}
    headers2 = HTTP::Headers{"Content-Type" => "application/x-amz-json-1.1"}
    uri = URI.parse("https://secretsmanager.us-east-1.amazonaws.com/")
    body = %({"SecretId":"test"})
    fixed_time = Time.utc(2026, 4, 28, 12, 0, 0)

    signer.sign("POST", uri, headers1, body, fixed_time)
    signer.sign("POST", uri, headers2, body, fixed_time)

    headers1["Authorization"].should eq headers2["Authorization"]
  end

  it "produces a well-formed Authorization header" do
    signer = CRE::Aws::SigV4.new("AKID", "secret", "us-east-1", "secretsmanager")
    h = HTTP::Headers{"Content-Type" => "application/x-amz-json-1.1"}
    signer.sign("POST", URI.parse("https://secretsmanager.us-east-1.amazonaws.com/"), h, "{}")

    h["Authorization"].should match(/^AWS4-HMAC-SHA256 Credential=AKID\/\d{8}\/us-east-1\/secretsmanager\/aws4_request, SignedHeaders=[^,]+, Signature=[a-f0-9]{64}$/)
    h["X-Amz-Date"].should match(/^\d{8}T\d{6}Z$/)
    h["X-Amz-Content-SHA256"].size.should eq 64
    h["Host"].should eq "secretsmanager.us-east-1.amazonaws.com"
  end

  it "different bodies produce different signatures" do
    signer = CRE::Aws::SigV4.new("AKID", "secret", "us-east-1", "secretsmanager")
    h1 = HTTP::Headers{"Content-Type" => "application/x-amz-json-1.1"}
    h2 = HTTP::Headers{"Content-Type" => "application/x-amz-json-1.1"}
    uri = URI.parse("https://secretsmanager.us-east-1.amazonaws.com/")
    fixed = Time.utc(2026, 1, 1)

    signer.sign("POST", uri, h1, %({"a":1}), fixed)
    signer.sign("POST", uri, h2, %({"a":2}), fixed)
    h1["Authorization"].should_not eq h2["Authorization"]
  end

  it "includes session token header when provided" do
    signer = CRE::Aws::SigV4.new(
      access_key_id: "AKID",
      secret_access_key: "secret",
      region: "us-east-1",
      service: "secretsmanager",
      session_token: "FAKETOKEN",
    )
    h = HTTP::Headers{"Content-Type" => "application/x-amz-json-1.1"}
    signer.sign("POST", URI.parse("https://secretsmanager.us-east-1.amazonaws.com/"), h, "{}")
    h["X-Amz-Security-Token"].should eq "FAKETOKEN"
    h["Authorization"].should contain "x-amz-security-token"
  end

  it "signs the parameters of a query in the same order, however the URL lists them" do
    signer = CRE::Aws::SigV4.new("AKID", "secret", "us-east-1", "secretsmanager")
    signatures = {"b=2&b=1&a=3", "a=3&b=1&b=2", "b=1&a=3&b=2"}.map do |query|
      headers = HTTP::Headers.new
      signer.sign("GET", URI.parse("https://secretsmanager.us-east-1.amazonaws.com/?#{query}"), headers, "", Time.utc(2026, 1, 1))
      headers["Authorization"]
    end
    signatures.to_a.uniq.size.should eq 1
  end

  {
    "https://aws.test/"      => "aws.test",
    "https://aws.test:443/"  => "aws.test",
    "http://aws.test:80/"    => "aws.test",
    "http://aws.test:4566/"  => "aws.test:4566",
    "https://aws.test:8443/" => "aws.test:8443",
  }.each do |url, host|
    it "signs the host #{host} for #{url}" do
      headers = HTTP::Headers.new
      CRE::Aws::SigV4.new("AKID", "secret", "us-east-1", "secretsmanager").sign("POST", URI.parse(url), headers, "{}")
      headers["Host"].should eq host
    end
  end
end
