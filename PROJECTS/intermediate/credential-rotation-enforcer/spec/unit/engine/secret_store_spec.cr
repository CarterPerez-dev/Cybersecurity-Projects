# ===================
# ©AngelaMos | 2026
# secret_store_spec.cr
#
# Tests for storing a secret encrypted and opening it again
#
# Tests:
#   What was stored opens again
#   The ciphertext of one version does not open as another version
#   One that names the credential but no version does not open at all
#
# Connects to:
#   secret_store.cr - the code under test
#   envelope.cr, kek.cr - seal the text that names no version
#   sqlite_persistence.cr - keeps the versions in memory
# ===================

require "../../spec_helper"
require "../../../src/cre/engine/secret_store"
require "../../../src/cre/crypto/kek"
require "../../../src/cre/persistence/sqlite/sqlite_persistence"

private def envelope : CRE::Crypto::Envelope
  ENV["TEST_KEK_STORE"] = "0" * 64
  CRE::Crypto::Envelope.new(CRE::Crypto::Kek::EnvKek.new("TEST_KEK_STORE", version: 1))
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
  yield CRE::Engine::SecretStore.new(persist, envelope), persist, credential
ensure
  persist.try(&.close)
end

private def secret(text : String) : CRE::Domain::NewSecret
  CRE::Domain::NewSecret.new(text.to_slice)
end

describe CRE::Engine::SecretStore do
  it "opens what it stored" do
    with_store do |store, persist, credential|
      version = persist.versions.find(store.store(credential, secret("hunter2"))).not_nil!
      String.new(store.open(credential, version)).should eq "hunter2"
    end
  end

  it "does not open one version's ciphertext as another version" do
    with_store do |store, persist, credential|
      old_id = store.store(credential, secret("old"))
      new_id = store.store(credential, secret("new"))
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
