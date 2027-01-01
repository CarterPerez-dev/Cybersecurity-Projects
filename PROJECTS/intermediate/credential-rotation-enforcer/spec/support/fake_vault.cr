# ===================
# ©AngelaMos | 2026
# fake_vault.cr
#
# Stand-in for Vault's database logins and their leases
#
# Every read of the role issues another login with a lease of its own, and a
# lease can be renewed until it is revoked. on_issue and on_revoke run while a
# request is being answered, so a spec can step in at that moment.
#
# Key exports:
#   FakeVault - issued and revoked list the leases, lease names one by number
#   protected_leases - leases whose revocation is refused with 403
#   may_renew - false for a token that is not allowed to renew a lease
#   FakeVault.credential - a credential for the role
#
# Connects to:
#   client.cr (vault) - sends the requests that WebMock answers here
#   rotation_orchestrator_spec.cr, rotate_spec.cr - rotate against it
# ===================

require "json"
require "webmock"

class FakeVault
  ADDRESS   = "http://vault.test"
  ROLE_PATH = "database/creds/app"

  getter issued = [] of String
  getter revoked = [] of String
  property on_issue : -> Nil = -> { }
  property on_revoke : String -> Nil = ->(_lease_id : String) { }
  getter protected_leases = [] of String
  property? may_renew = true

  def initialize
    WebMock.stub(:get, "#{ADDRESS}/v1/#{ROLE_PATH}").to_return do |_request|
      @issued << "#{ROLE_PATH}/lease-#{@issued.size + 1}"
      @on_issue.call
      respond(200, {
        lease_id: @issued.last, lease_duration: 3600,
        data: {username: "v-app-#{@issued.size}", password: "password-#{@issued.size}"},
      })
    end
    WebMock.stub(:put, "#{ADDRESS}/v1/sys/leases/renew").to_return do |request|
      next respond(403, {errors: ["permission denied"]}) unless @may_renew
      live = @issued.includes?(lease_id(request)) && !@revoked.includes?(lease_id(request))
      live ? respond(200, {lease_duration: 3600}) : respond(400, {errors: ["lease not found"]})
    end
    WebMock.stub(:put, "#{ADDRESS}/v1/sys/leases/revoke").to_return do |request|
      next respond(403, {errors: ["permission denied"]}) if @protected_leases.includes?(lease_id(request))
      @on_revoke.call(lease_id(request))
      @revoked << lease_id(request)
      HTTP::Client::Response.new(204)
    end
  end

  def lease(number : Int32) : String
    "#{ROLE_PATH}/lease-#{number}"
  end

  def self.credential(tags = {} of String => String, created_at : Time = Time.utc) : CRE::Domain::Credential
    CRE::Domain::Credential.new(
      id: UUID.random, external_id: ROLE_PATH, kind: :vault_dynamic, name: "app",
      tags: {"role_path" => ROLE_PATH}.merge(tags), created_at: created_at,
    )
  end

  private def lease_id(request : HTTP::Request) : String
    JSON.parse(request.body.to_s)["lease_id"].as_s
  end

  private def respond(status : Int32, body) : HTTP::Client::Response
    HTTP::Client::Response.new(status, body: body.to_json)
  end
end
