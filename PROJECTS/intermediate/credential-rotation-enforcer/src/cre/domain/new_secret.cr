# ===================
# ©AngelaMos | 2026
# new_secret.cr
#
# The new secret of a rotation, still in plain text
#
# A rotator returns it from generate. In spite of its name, ciphertext is not
# encrypted: the later steps and delivery.cr use the secret as it is, and only
# secret_store.cr encrypts it, for the database. So nobody may log it or store
# it in another way. metadata is stored and logged as plain text. It takes what
# the later steps need, such as the id of a lease, and no secret.
#
# Connects to:
#   rotator.cr - generate returns it, and the other steps take it
#   secret_store.cr - makes an encrypted CredentialVersion of it
#   delivery.cr - writes ciphertext into the file of the consumer
# ===================

module CRE::Domain
  struct NewSecret
    getter ciphertext : Bytes
    getter metadata : Hash(String, String)
    getter generated_at : Time

    def initialize(
      @ciphertext : Bytes,
      @metadata : Hash(String, String) = {} of String => String,
      @generated_at : Time = Time.utc,
    )
    end
  end
end
