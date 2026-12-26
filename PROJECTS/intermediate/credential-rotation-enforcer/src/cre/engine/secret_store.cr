# ===================
# ©AngelaMos | 2026
# secret_store.cr
# ===================

require "uuid"
require "../crypto/envelope"
require "../domain/credential"
require "../domain/credential_version"
require "../domain/new_secret"
require "../persistence/persistence"

module CRE::Engine
  # Sealing and opening a secret have to build the same AAD, which is why they live together.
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

    # The version is in here so that an old secret does not open once it is copied into the row of a
    # newer one. This does not cover credentials.current_version_id: whoever can write to that table can
    # still name an older row as the current one.
    private def aad(c : Domain::Credential, version_id : UUID) : Bytes
      "cred=#{c.id}|kind=#{c.kind}|version=#{version_id}".to_slice
    end
  end
end
