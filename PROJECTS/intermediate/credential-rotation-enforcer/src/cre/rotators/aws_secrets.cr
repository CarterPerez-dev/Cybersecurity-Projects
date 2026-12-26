# ===================
# ©AngelaMos | 2026
# aws_secrets.cr
# ===================

require "../aws/secrets_client"
require "../crypto/random"
require "./rotator"

module CRE::Rotators
  # AwsSecretsRotator implements the 4-step rotation contract for a value that
  # is defined by Secrets Manager alone, such as a signing key or a token that
  # both sides read from there:
  #
  #   1. generate -> GetSecretValue, then PutSecretValue with AWSPENDING label
  #   2. apply    -> no-op (PutSecretValue exposed it; AWSPENDING already attached)
  #   3. verify   -> GetSecretValue by version_id, confirm decoded value matches
  #   4. commit   -> UpdateSecretVersionStage move AWSCURRENT to new, AWSPREVIOUS to old
  #   rollback_apply -> remove AWSPENDING stage from the new version
  #
  # It has no counterpart to setSecret in the AWS rotation templates, so it must
  # not be used for a password that a database or service also has to accept:
  # that system would keep the old one.
  #
  # Required Credential.tags:
  #   "secret_arn"   - the AWS Secrets Manager ARN or name
  #   "json_key"     - the field to replace, required when the secret is JSON
  #   "value_length" - optional, bytes of random payload (default 32)
  class AwsSecretsRotator < Rotator
    DEFAULT_BYTES = 32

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
      bytes = (c.tag("value_length") || DEFAULT_BYTES.to_s).to_i
      raw = CRE::Crypto::Random.bytes(bytes)
      fresh = Base64.urlsafe_encode(raw, padding: false)

      current = @client.get_secret_value(secret_arn, version_stage: Aws::SecretsManagerClient::AWSCURRENT)
      new_value = replace_in(current.secret_string, c.tag("json_key"), fresh)
      version = @client.put_secret_value(secret_arn, new_value)
      Domain::NewSecret.new(
        ciphertext: new_value.to_slice,
        metadata: {
          "version_id"          => version.version_id,
          "replaced_version_id" => current.version_id,
          "secret_arn"          => secret_arn,
        },
      )
    end

    def apply(c : Domain::Credential, s : Domain::NewSecret) : Nil
      _ = {c, s}
      # No-op: PutSecretValue with AWSPENDING already made the new version available.
    end

    def verify(c : Domain::Credential, s : Domain::NewSecret) : Bool
      version_id = s.metadata["version_id"]
      secret_arn = s.metadata["secret_arn"]
      retrieved = @client.get_secret_value(secret_arn, version_id: version_id)
      expected = String.new(s.ciphertext)
      retrieved.secret_string == expected
    rescue
      false
    end

    def commit(c : Domain::Credential, s : Domain::NewSecret) : Nil
      _ = c
      version_id = s.metadata["version_id"]
      secret_arn = s.metadata["secret_arn"]

      # Names the version that generate read, not the one that is current now: AWS refuses the
      # move when they differ, and that keeps a value stored in the meantime from being lost.
      @client.update_secret_version_stage(
        secret_arn,
        Aws::SecretsManagerClient::AWSCURRENT,
        move_to_version_id: version_id,
        remove_from_version_id: s.metadata["replaced_version_id"],
      )

      # Remove AWSPENDING from new version (it's now AWSCURRENT)
      @client.update_secret_version_stage(
        secret_arn,
        Aws::SecretsManagerClient::AWSPENDING,
        remove_from_version_id: version_id,
      ) rescue nil
    end

    def rollback_apply(c : Domain::Credential, s : Domain::NewSecret) : Nil
      _ = c
      version_id = s.metadata["version_id"]?
      secret_arn = s.metadata["secret_arn"]?
      return unless version_id && secret_arn
      @client.update_secret_version_stage(
        secret_arn,
        Aws::SecretsManagerClient::AWSPENDING,
        remove_from_version_id: version_id,
      ) rescue nil
    end

    # Readers of a JSON secret use its other fields too, so a document is only ever edited in the
    # one field json_key names, and otherwise left alone.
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
