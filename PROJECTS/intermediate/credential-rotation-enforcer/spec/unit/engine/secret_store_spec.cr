# ===================
# ©AngelaMos | 2026
# secret_store_spec.cr
#
# Tests for storing a secret encrypted and opening it again
#
# STORED is the row of a secret as it stands in a database. It has to open for
# as long as there are such databases, so its bytes must never be made anew.
#
# Tests:
#   What was stored opens again, STORED included
#   The ciphertext of one version does not open as another version
#   One that names the credential but no version does not open at all
#
# Connects to:
#   secret_store.cr - the code under test
#   envelope.cr, kek.cr - seal the text that names no version
#   sqlite_persistence.cr - keeps the versions in memory
# ===================

require "../../spec_helper"
require "../../support/daemon"
require "../../../src/cre/engine/secret_store"
require "../../../src/cre/crypto/kek"
require "../../../src/cre/persistence/sqlite/sqlite_persistence"

private STORED_UNDER = {hex: "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20", version: 3}
private STORED_FOR   = CRE::Domain::Credential.new(
  id: UUID.new("7d1a9e44-2b3c-4a86-8e0f-5c9b1d6a4f02"), external_id: "x", kind: :vault_dynamic, name: "x", tags: {} of String => String,
)
private STORED = CRE::Domain::CredentialVersion.new(
  id: UUID.new("4fa602d9-7157-4195-babe-baaa4877239d"), credential_id: STORED_FOR.id,
  ciphertext: "4950823986b61e3e958395bc3f51ac5a841e8823bb8550c25e8532fda0c417dbdf9e88".hexbytes,
  dek_wrapped: "028070b8609040ecd04b1be3eab60e20ef3bebc4922e664e7a9fe7514f92ed613c2d2c9ee71cde08f706fe4b8b68b2a34180be5be4d2b2e7947391e4".hexbytes,
  kek_version: STORED_UNDER[:version], algorithm_id: 1_i16,
)

private def envelope(hex : String = "0" * 64, version : Int32 = 1) : CRE::Crypto::Envelope
  ENV["TEST_KEK_STORE"] = hex
  CRE::Crypto::Envelope.new(CRE::Crypto::Kek::EnvKek.new("TEST_KEK_STORE", version: version))
ensure
  ENV.delete("TEST_KEK_STORE")
end

private def with_store(& : CRE::Engine::SecretStore, CRE::Persistence::Sqlite::SqlitePersistence, CRE::Domain::Credential ->) : Nil
  persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
  persist.migrate!
  credential = CRE::Domain::Credential.new(
    id: UUID.random, external_id: "x", kind: :env_file, name: "x", tags: {} of String => String,
  )
  persist.credentials.insert(credential)
  yield CRE::Engine::SecretStore.new(persist.versions, envelope), persist, credential
ensure
  persist.try(&.close)
end

private def secret(text : String) : CRE::Domain::NewSecret
  CRE::Domain::NewSecret.new(text.to_slice)
end

describe CRE::Engine::SecretStore do
  it "opens what it stored under the id it was given" do
    with_store do |store, persist, credential|
      id = UUID.random
      store.store(credential, secret("hunter2"), id)
      String.new(store.open(credential, persist.versions.find(id).not_nil!)).should eq "hunter2"
    end
  end

  it "opens a secret that has been in a database for years" do
    DaemonSpec.database do |persist|
      store = CRE::Engine::SecretStore.new(persist.versions, envelope(**STORED_UNDER))
      String.new(store.open(STORED_FOR, STORED)).should eq "hunter2"
    end
  end

  it "does not open one version's ciphertext as another version" do
    with_store do |store, persist, credential|
      old_id, new_id = UUID.random, UUID.random
      store.store(credential, secret("old"), old_id)
      store.store(credential, secret("new"), new_id)
      persist.db.exec(
        "UPDATE credential_versions SET (ciphertext, dek_wrapped) = (SELECT ciphertext, dek_wrapped FROM credential_versions WHERE id = ?) WHERE id = ?",
        old_id.to_s, new_id.to_s,
      )
      expect_raises(CRE::Crypto::Aead::Error) { store.open(credential, persist.versions.find(new_id).not_nil!) }
    end
  end

  it "does not open a ciphertext that is bound to the credential only, because it could stand in any of its rows" do
    with_store do |store, _persist, credential|
      sealed = envelope.seal("old".to_slice, "cred=#{credential.id}|kind=#{credential.kind}".to_slice)
      version = CRE::Domain::CredentialVersion.new(
        id: UUID.random, credential_id: credential.id,
        ciphertext: sealed.ciphertext, dek_wrapped: sealed.dek_wrapped,
        kek_version: sealed.kek_version, algorithm_id: sealed.algorithm_id,
      )
      expect_raises(CRE::Crypto::Aead::Error) { store.open(credential, version) }
    end
  end
end
