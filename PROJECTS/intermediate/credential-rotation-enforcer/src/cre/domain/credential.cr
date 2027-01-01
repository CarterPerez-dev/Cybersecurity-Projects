# ===================
# ©AngelaMos | 2026
# credential.cr
#
# A credential of the inventory, with its kind, its tags and its age
#
# It has no secret in it, only the ids of the stored versions. The policies
# count its age from rotation_anchor, which is the last rotation, or created_at
# before the first one. pending_version_id names a stored secret that may be in
# use instead of the current one, because its rotation is running or was cut
# off. A kind must keep its name: the database stores it as text, and every
# stored secret is bound to it. Under another name, neither the row nor its
# secrets could be read any more.
#
# Key exports:
#   Credential - one row, and tag to look up a tag by string or symbol
#   CredentialKind - decides which rotator is responsible
#
# Connects to:
#   credentials_repo.cr - stores it, once for SQLite and once for Postgres
#   policy.cr - compares the age with max_age
#   secret_store.cr - binds each stored secret to the id and the kind
# ===================

require "uuid"

module CRE::Domain
  enum CredentialKind
    AwsSecretsmgr
    VaultDynamic
    GithubPat
    EnvFile
  end

  record Credential,
    id : UUID,
    external_id : String,
    kind : CredentialKind,
    name : String,
    tags : Hash(String, String),
    current_version_id : UUID? = nil,
    pending_version_id : UUID? = nil,
    previous_version_id : UUID? = nil,
    created_at : Time = Time.utc,
    updated_at : Time = Time.utc,
    last_rotated_at : Time? = nil do
    def tag(key : String | Symbol) : String?
      @tags[key.to_s]?
    end

    def rotation_anchor : Time
      @last_rotated_at || @created_at
    end
  end
end
