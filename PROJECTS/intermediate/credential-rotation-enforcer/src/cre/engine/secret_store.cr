# ===================
# ©AngelaMos | 2026
# secret_store.cr
#
# Stores rotated secrets encrypted and opens them again
#
# Both directions have to build the same AAD, so they stay in one file. If its
# text changes, no secret that is already stored opens any more. The AAD names
# the credential, its kind and the version, so an old secret does not open once
# somebody copies it into the row of a newer version. It does not protect
# credentials.current_version_id: whoever can write to that table can still
# make an older version the current one.
#
# Key exports:
#   SecretStore - store gives the id of the new version, open gives the secret
#
# Connects to:
#   envelope.cr - encrypts and decrypts under the KEK
#   rotation_orchestrator.cr - stores the new secret before commit
#   secret.cr - opens one for 'cre secret show'
# ===================

require "uuid"
require "../crypto/envelope"
require "../domain/credential"
require "../domain/credential_version"
require "../domain/new_secret"
require "../persistence/persistence"

module CRE::Engine
  class SecretStore
    def initialize(@persistence : Persistence::Persistence, @envelope : Crypto::Envelope)
    end

    def store(c : Domain::Credential, secret : Domain::NewSecret) : UUID
      id = UUID.random
      sealed = @envelope.seal(secret.ciphertext, aad(c, id))
      @persistence.versions.insert(Domain::CredentialVersion.new(
        id: id,
        credential_id: c.id,
        ciphertext: sealed.ciphertext,
        dek_wrapped: sealed.dek_wrapped,
        kek_version: sealed.kek_version,
        algorithm_id: sealed.algorithm_id,
        metadata: secret.metadata,
        generated_at: secret.generated_at,
      ))
      id
    end

    def open(c : Domain::Credential, version : Domain::CredentialVersion) : Bytes
      sealed = Crypto::SealedSecret.new(version.ciphertext, version.dek_wrapped, version.kek_version, version.algorithm_id)
      @envelope.open(sealed, aad(c, version.id))
    end

    private def aad(c : Domain::Credential, version_id : UUID) : Bytes
      "cred=#{c.id}|kind=#{c.kind}|version=#{version_id}".to_slice
    end
  end
end
