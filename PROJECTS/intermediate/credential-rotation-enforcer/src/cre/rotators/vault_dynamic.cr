# ===================
# ©AngelaMos | 2026
# vault_dynamic.cr
#
# Replaces a database login that Vault issues
#
# generate gets a new login for the role in the role_path tag, and commit
# revokes the leases in current_lease_id. Each rotation puts its own lease into
# that tag and keeps the ones that it could not revoke, so it only has to be set
# by hand to replace a login that cre has not issued. verify renews the new
# lease. That shows that Vault knows the login, not that the database takes it.
# If Vault refuses, for example because the token may not renew a lease, its
# answer becomes the reason of the failed rotation.
#
# Connects to:
#   client.cr (vault) - has the requests to Vault
#   rotator.cr - the contract of the four steps
#   rotation_orchestrator.cr - delivers the login and stores next_tags
#   bootstrap.cr - registers it if VAULT_ADDR and VAULT_TOKEN are set
# ===================

require "json"
require "../vault/client"
require "./rotator"

module CRE::Rotators
  class VaultDynamicRotator < Rotator
    def initialize(@client : Vault::Client)
    end

    def kind : Symbol
      :vault_dynamic
    end

    def can_rotate?(c : Domain::Credential) : Bool
      c.kind.vault_dynamic? && !c.tag("role_path").nil?
    end

    def generate(c : Domain::Credential) : Domain::NewSecret
      raise RotatorError.new("missing 'role_path' tag") unless can_rotate?(c)
      role_path = c.tag("role_path").not_nil!
      ds = @client.read_dynamic(role_path)

      payload = {
        "username" => ds.username,
        "password" => ds.password,
      }.to_json

      Domain::NewSecret.new(
        plaintext: payload.to_slice,
        metadata: {
          "lease_id"       => ds.lease_id,
          "lease_duration" => ds.lease_duration.to_s,
          "old_lease_id"   => c.tag("current_lease_id") || "",
          "username"       => ds.username,
        },
      )
    end

    def apply(c : Domain::Credential, s : Domain::NewSecret) : Nil
      _ = {c, s}
    end

    def verify(c : Domain::Credential, s : Domain::NewSecret) : Bool
      _ = c
      lease_id = s.metadata["lease_id"]?
      return false if lease_id.nil? || lease_id.empty?
      @client.renew_lease(lease_id)
      true
    end

    def commit(c : Domain::Credential, s : Domain::NewSecret) : Nil
      _ = c
      old_leases(s).each { |lease_id| @client.revoke_lease(lease_id) }
    end

    def needs_delivery? : Bool
      true
    end

    def next_tags(s : Domain::NewSecret, committed : Bool) : Hash(String, String)
      still_valid = committed ? [] of String : old_leases(s)
      {"current_lease_id" => (still_valid << s.metadata["lease_id"]).join(',')}
    end

    def rollback_apply(c : Domain::Credential, s : Domain::NewSecret) : Nil
      _ = c
      lease_id = s.metadata["lease_id"]?
      return if lease_id.nil? || lease_id.empty?
      @client.revoke_lease(lease_id)
    end

    private def old_leases(s : Domain::NewSecret) : Array(String)
      (s.metadata["old_lease_id"]? || "").split(',', remove_empty: true)
    end
  end
end
