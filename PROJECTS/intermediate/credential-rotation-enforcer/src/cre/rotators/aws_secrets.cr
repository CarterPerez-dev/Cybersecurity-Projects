# ===================
# ©AngelaMos | 2026
# aws_secrets.cr
#
# Replaces a value in AWS Secrets Manager
#
# Only for a value that Secrets Manager alone defines, such as a signing key. No
# step tells a database or another service about the new value, so a password of
# theirs would stop working. The secret_arn tag names the secret, json_key the
# field to replace if it is JSON, and value_length the number of random bytes.
# commit takes AWSCURRENT from the version that generate has read. AWS refuses
# that if somebody has stored another value since. AWSPENDING may stay on the
# new version after that: nobody reads it, and the next rotation moves it.
#
# Connects to:
#   secrets_client.cr - has the calls to AWS
#   rotator.cr - the contract of the four steps, and random_value
#   bootstrap.cr - registers it if the AWS keys are set
# ===================

require "log"
require "../aws/secrets_client"
require "./rotator"

module CRE::Rotators
  class AwsSecretsRotator < Rotator
    Log = ::Log.for("cre.aws_secrets")

    def initialize(@client : Aws::SecretsManagerClient)
    end

    def kind : Symbol
      :aws_secretsmgr
    end

    def can_rotate?(c : Domain::Credential) : Bool
      c.kind.aws_secretsmgr? && !c.tag("secret_arn").nil?
    end

    def generate(c : Domain::Credential) : Domain::NewSecret
      raise RotatorError.new("missing 'secret_arn' tag") unless can_rotate?(c)
      secret_arn = c.tag("secret_arn").not_nil!
      fresh = random_value(c, "value_length")

      current = @client.get_secret_value(secret_arn, version_stage: Aws::SecretsManagerClient::AWSCURRENT)
      new_value = replace_in(current.secret_string, c.tag("json_key"), fresh)
      version = @client.put_secret_value(secret_arn, new_value)
      Domain::NewSecret.new(
        plaintext: new_value.to_slice,
        metadata: {
          "version_id"          => version.version_id,
          "replaced_version_id" => current.version_id,
          "secret_arn"          => secret_arn,
        },
      )
    end

    def apply(c : Domain::Credential, s : Domain::NewSecret) : Nil
      _ = {c, s}
    end

    def verify(c : Domain::Credential, s : Domain::NewSecret) : Bool
      _ = c
      retrieved = @client.get_secret_value(s.metadata["secret_arn"], version_id: s.metadata["version_id"])
      retrieved.secret_string == String.new(s.plaintext)
    end

    def commit(c : Domain::Credential, s : Domain::NewSecret) : Nil
      _ = c
      version_id = s.metadata["version_id"]
      secret_arn = s.metadata["secret_arn"]

      @client.update_secret_version_stage(
        secret_arn,
        Aws::SecretsManagerClient::AWSCURRENT,
        move_to_version_id: version_id,
        remove_from_version_id: s.metadata["replaced_version_id"],
      )

      begin
        remove_pending_label(s)
      rescue ex
        Log.warn(exception: ex) { "version #{version_id} of #{secret_arn} is in use, but still has the label AWSPENDING" }
      end
    end

    def rollback_apply(c : Domain::Credential, s : Domain::NewSecret) : Nil
      _ = c
      remove_pending_label(s)
    end

    private def remove_pending_label(s : Domain::NewSecret) : Nil
      @client.update_secret_version_stage(
        s.metadata["secret_arn"],
        Aws::SecretsManagerClient::AWSPENDING,
        remove_from_version_id: s.metadata["version_id"],
      )
    end

    private def replace_in(current : String?, json_key : String?, fresh : String) : String
      raise RotatorError.new("the secret has no SecretString; binary secrets are not supported") if current.nil?
      if json_key.nil?
        return fresh unless current.lstrip.starts_with?('{') || current.lstrip.starts_with?('[')
        raise RotatorError.new("the secret is a JSON document; name the field to replace in the 'json_key' tag")
      end

      fields = JSON.parse(current).as_h? rescue nil
      unless fields && fields.has_key?(json_key)
        raise RotatorError.new("the secret is not a JSON object with a '#{json_key}' field, which its 'json_key' tag names")
      end
      fields.merge({json_key => JSON::Any.new(fresh)}).to_json
    end
  end
end
