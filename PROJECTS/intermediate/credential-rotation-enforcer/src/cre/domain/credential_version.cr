# ===================
# ©AngelaMos | 2026
# credential_version.cr
#
# One stored version of a secret, encrypted
#
# Its id is the one of the rotation that has stored it. ciphertext is the secret
# under a key of its own, and dek_wrapped is that key under the KEK that
# kek_version names. metadata is stored as plain text, so a rotator must not put
# a secret into it. revoked_at marks a version that was withdrawn because its
# rotation failed. One that was replaced later has no such mark.
#
# Connects to:
#   secret_store.cr - makes one for each rotation, and opens it
#   versions_repo.cr - stores it, once for SQLite and once for Postgres
#   rotation_orchestrator.cr - revokes the version of a failed rotation
# ===================

require "uuid"

module CRE::Domain
  struct CredentialVersion
    getter id : UUID
    getter credential_id : UUID
    getter ciphertext : Bytes
    getter dek_wrapped : Bytes
    getter kek_version : Int32
    getter algorithm_id : Int16
    getter metadata : Hash(String, String)
    getter generated_at : Time
    getter revoked_at : Time?

    def initialize(
      @id : UUID,
      @credential_id : UUID,
      @ciphertext : Bytes,
      @dek_wrapped : Bytes,
      @kek_version : Int32,
      @algorithm_id : Int16,
      @metadata : Hash(String, String) = {} of String => String,
      @generated_at : Time = Time.utc,
      @revoked_at : Time? = nil,
    )
    end

    def revoked? : Bool
      !@revoked_at.nil?
    end
  end
end
