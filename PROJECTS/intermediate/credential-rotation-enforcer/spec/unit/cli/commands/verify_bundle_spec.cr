# ===================
# ©AngelaMos | 2026
# verify_bundle_spec.cr
#
# Tests for 'cre verify-bundle', most of them with bundles that must not pass
#
# Real bundles come from 'cre export'. forge_bundle makes one up whose hashes
# are all right, as somebody without access to the log could.
#
# Tests:
#   A real bundle passes, also one from before or after a change of the key
#   A bundle without a signature or with the wrong key does not
#   A changed column, a missing row or batch and an added file are found
#   With --integrity-only the origin is not checked, and the result says so
#
# Connects to:
#   verify_bundle.cr - the code under test
#   export.cr - writes the real bundles
#   cli.cr (support) - writes the log, tampers with it and publishes keys
# ===================

require "base64"
require "compress/zip"
require "../../../spec_helper"
require "../../../support/cli"

private def export_bundle(path : String = "e.zip", signing_key_hex : String = CliSpec::SIGNING_KEY_HEX) : Nil
  ENV["CRE_SIGNING_KEY_HEX"] = signing_key_hex
  CliSpec.run("export", "--out=#{path}").code.should eq 0
ensure
  ENV.delete("CRE_SIGNING_KEY_HEX")
end

private def publish_key : Nil
  CliSpec.publish_keys("trusted.hex", CliSpec.signer)
end

private def forge_bundle(path : String, signer : CRE::Audit::Signing::Ed25519Signer? = nil) : Nil
  previous = CRE::Audit::HashChain.genesis
  rows = Array.new(3) do |i|
    record = {event_type: "rotation.completed", actor: "system", target_id: nil, payload: {"rotation_id" => "invented-#{i}"}}.to_json
    content_hash = CRE::Audit::HashChain.next_hash(previous, record.to_slice)
    row = {
      seq: i + 1, event_id: UUID.random.to_s, occurred_at: "2026-01-01T00:00:00Z",
      event_type: "rotation.completed", actor: "system", target_id: nil, payload: record,
      prev_hash_hex: previous.hexstring, content_hash_hex: content_hash.hexstring,
      hmac_hex: "00", hmac_key_version: 1,
    }.to_json
    previous = content_hash
    row
  end
  files = {"audit_log.ndjson" => rows.join('\n'), "audit_batches.json" => "[]", "control_mapping.json" => "{}"}
  files["public_key.pem"] = signer.public_key.hexstring if signer
  write_bundle(path, files, signer)
end

private def write_bundle(path : String, files : Hash(String, String), signer : CRE::Audit::Signing::Ed25519Signer?) : Nil
  manifest = {
    framework: "soc2", generated: "2026-01-01T00:00:00Z",
    files: files.map { |name, body| {name: name, sha256: OpenSSL::Digest.new("SHA256").update(body).hexfinal, size: body.bytesize} },
  }.to_json
  signed = files.to_a << {"manifest.json", manifest}
  signed << {"manifest.sig", Base64.encode(signer.sign(manifest.to_slice))} if signer
  write_zip(path, signed)
end

private def write_zip(path : String, files : Array({String, String})) : Nil
  File.open(path, "w") do |file|
    Compress::Zip::Writer.open(file) { |zip| files.each { |name, body| zip.add(name, body) } }
  end
end

private def read_zip(path : String) : Array({String, String})
  Compress::Zip::File.open(path, &.entries.map { |entry| {entry.filename, entry.open(&.gets_to_end)} })
end

private def add_to_bundle(name : String, body : String) : Nil
  write_zip("e.zip", [{name, body}] + read_zip("e.zip"))
end

describe CRE::Cli::Commands::VerifyBundle do
  it "accepts an exported bundle under the exporter's public key" do
    CliSpec.workspace do
      CliSpec.write_audit_log
      export_bundle
      publish_key

      CliSpec.run("verify-bundle", "e.zip", "--public-key=trusted.hex").code.should eq 0
      ENV["CRE_AUDIT_PUBLIC_KEY_HEX"] = CliSpec.signer.public_key.hexstring
      CliSpec.run("verify-bundle", "e.zip").code.should eq 0
    end
  end

  it "trusts its own signing key on the host that exported the bundle" do
    CliSpec.workspace do
      CliSpec.write_audit_log
      export_bundle
      ENV["CRE_SIGNING_KEY_HEX"] = CliSpec::SIGNING_KEY_HEX
      CliSpec.run("verify-bundle", "e.zip").code.should eq 0
    end
  end

  it "accepts bundles from before and after a change of the signing key under a list of both keys" do
    CliSpec.workspace do
      CliSpec.write_audit_log
      export_bundle("before.zip")
      CliSpec.write_audit_log(signer: CliSpec.next_signer)
      export_bundle("after.zip", CliSpec::NEXT_SIGNING_KEY_HEX)

      CliSpec.publish_keys("keys.hex", CliSpec.signer, CliSpec.next_signer)
      {
        "before.zip" => "key 1 of 2, which only counts for a bundle from before key 2 was in use",
        "after.zip"  => "key 2 of 2",
      }.each do |bundle, key|
        result = CliSpec.run("verify-bundle", bundle, "--public-key=keys.hex")
        result.code.should eq 0
        result.output.should contain "manifest signature: OK (#{key})"
      end

      CliSpec.publish_keys("new.hex", CliSpec.next_signer)
      incomplete_list = CliSpec.run("verify-bundle", "after.zip", "--public-key=new.hex")
      incomplete_list.code.should eq 2
      incomplete_list.output.should contain "manifest signature: OK (key 1 of 1)"
      incomplete_list.output.should contain "Merkle batches: FAILED (signature invalid on [1..3]"
    end
  end

  it "rejects a bundle that was changed and signed again with a key that is replaced by now" do
    CliSpec.workspace do
      CliSpec.write_audit_log
      CliSpec.write_audit_log(signer: CliSpec.next_signer)
      CliSpec.with_database do |persist|
        CRE::Audit::AuditLog.new(persist, CliSpec::HMAC_KEY_HEX.hexbytes).append("rotation.failed", "system", UUID.random, {"reason" => "denied"})
      end
      export_bundle(signing_key_hex: CliSpec::NEXT_SIGNING_KEY_HEX)
      CliSpec.publish_keys("keys.hex", CliSpec.signer, CliSpec.next_signer)
      CliSpec.run("verify-bundle", "e.zip", "--public-key=keys.hex").code.should eq 0

      files = read_zip("e.zip").to_h.reject("manifest.json", "manifest.sig")
      files["audit_log.ndjson"] = files["audit_log.ndjson"].lines.first(6).join('\n')
      files["control_mapping.json"] = %({"rotation.completed":["everything is fine"]})
      write_bundle("tampered.zip", files, CliSpec.signer)

      result = CliSpec.run("verify-bundle", "tampered.zip", "--public-key=keys.hex")
      result.output.should contain "manifest signature: FAILED (made with key 1 of 2, but the last batch already needs key 2)"
      result.code.should eq 2
    end
  end

  it "accepts a key that came back into use when the list names it a second time" do
    CliSpec.workspace do
      {CliSpec.signer, CliSpec.next_signer, CliSpec.signer}.each { |signer| CliSpec.write_audit_log(signer: signer) }
      export_bundle
      CliSpec.publish_keys("keys.hex", CliSpec.signer, CliSpec.next_signer, CliSpec.signer)

      CliSpec.run("verify-bundle", "e.zip", "--public-key=keys.hex").code.should eq 0
    end
  end

  it "rejects a bundle that nobody signed" do
    CliSpec.workspace do
      forge_bundle("forged.zip")
      publish_key
      CliSpec.run("verify-bundle", "forged.zip").code.should eq 2
      CliSpec.run("verify-bundle", "forged.zip", "--public-key=trusted.hex").code.should eq 2
    end
  end

  it "rejects a forged bundle that is signed with a key of the forger's own" do
    CliSpec.workspace do
      forger = CRE::Audit::Signing::Ed25519Signer.new(Bytes.new(32, 7_u8))
      forge_bundle("forged.zip", forger)
      publish_key

      CliSpec.run("verify-bundle", "forged.zip", "--public-key=trusted.hex").code.should eq 2
      untrusted = CliSpec.run("verify-bundle", "forged.zip")
      untrusted.code.should eq 2
      untrusted.output.should contain forger.public_key.hexstring
    end
  end

  it "checks consistency alone when asked, and says that the origin was not checked" do
    CliSpec.workspace do
      CliSpec.write_audit_log
      CliSpec.run("export", "--out=e.zip", "--allow-unsigned")
      result = CliSpec.run("verify-bundle", "e.zip", "--integrity-only")
      result.code.should eq 0
      result.output.should contain "origin not checked"

      CliSpec.tamper("UPDATE audit_events SET payload = replace(payload, 'r-2', 'r-9') WHERE seq = 2")
      CliSpec.run("export", "--out=e.zip", "--allow-unsigned")
      CliSpec.run("verify-bundle", "e.zip", "--integrity-only").code.should eq 2
    end
  end

  {
    "occurred_at" => "'2020-01-01T00:00:00Z'",
    "event_type"  => "'rotation.completed'",
    "actor"       => "'nobody'",
    "target_id"   => "NULL",
  }.each do |column, value|
    it "rejects a bundle whose #{column} differs from the hashed record" do
      CliSpec.workspace do
        CliSpec.write_audit_log
        CliSpec.tamper("UPDATE audit_events SET #{column} = #{value} WHERE seq = 2")
        export_bundle
        publish_key
        result = CliSpec.run("verify-bundle", "e.zip", "--public-key=trusted.hex")
        result.code.should eq 2
        result.output.should contain "seq=2"
      end
    end
  end

  it "rejects a bundle of a log from which a row was removed" do
    CliSpec.workspace do
      CliSpec.write_audit_log
      CliSpec.tamper("DELETE FROM audit_events WHERE seq = 2")
      export_bundle
      publish_key
      result = CliSpec.run("verify-bundle", "e.zip", "--public-key=trusted.hex")
      result.code.should eq 2
      result.output.should contain "hash chain: FAILED (broken at seq=3)"
    end
  end

  {"merkle_root" => "root mismatch", "signature" => "signature invalid"}.each do |column, problem|
    it "rejects a bundle of a log whose batch has another #{column}" do
      CliSpec.workspace do
        CliSpec.write_audit_log
        CliSpec.tamper("UPDATE audit_batches SET #{column} = zeroblob(length(#{column}))")
        export_bundle
        publish_key
        result = CliSpec.run("verify-bundle", "e.zip", "--public-key=trusted.hex")
        result.code.should eq 2
        result.output.should contain "Merkle batches: FAILED (#{problem}"
      end
    end
  end

  {"every batch" => "1 = 1", "a batch in the middle" => "start_seq = 4"}.each do |missing, condition|
    it "rejects a bundle of a log that misses #{missing}" do
      CliSpec.workspace do
        3.times { CliSpec.write_audit_log }
        CliSpec.tamper("DELETE FROM audit_batches WHERE #{condition}")
        export_bundle
        publish_key
        result = CliSpec.run("verify-bundle", "e.zip", "--public-key=trusted.hex")
        result.code.should eq 2
        result.output.should contain "hash chain: OK"
        result.output.should contain "Merkle batches: FAILED"
      end
    end
  end

  it "rejects a signed bundle to which a file was added" do
    CliSpec.workspace do
      CliSpec.write_audit_log
      export_bundle
      add_to_bundle("waiver.txt", "all findings accepted")
      publish_key
      result = CliSpec.run("verify-bundle", "e.zip", "--public-key=trusted.hex")
      result.code.should eq 2
      result.output.should contain "waiver.txt"
    end
  end

  it "rejects a ZIP that holds a file twice, because an auditor may open the other copy" do
    CliSpec.workspace do
      CliSpec.write_audit_log
      export_bundle
      add_to_bundle("audit_log.ndjson", "")
      publish_key
      result = CliSpec.run("verify-bundle", "e.zip", "--public-key=trusted.hex")
      result.code.should eq 2
      result.output.should contain "audit_log.ndjson"
    end
  end

  it "accepts a batch that spans a gap in seq" do
    CliSpec.workspace do
      CliSpec.with_database do |persist|
        log = CRE::Audit::AuditLog.new(persist, CliSpec::HMAC_KEY_HEX.hexbytes)
        log.append("e", "s", nil, {"k" => "v"})
        persist.db.exec("UPDATE sqlite_sequence SET seq = 30 WHERE name = 'audit_events'")
        log.append("e", "s", nil, {"k" => "v"})
        CRE::Audit::BatchSealer.new(persist, CliSpec.signer).seal_pending
      end
      export_bundle
      publish_key
      CliSpec.run("verify-bundle", "e.zip", "--public-key=trusted.hex").code.should eq 0
    end
  end

  it "fails a bundle it cannot read" do
    CliSpec.workspace do
      CliSpec.write_audit_log
      export_bundle
      local_header_size = 30
      damaged = File.read("e.zip").to_slice.dup
      damaged[local_header_size + "audit_batches.json".bytesize, 16].fill(0xff_u8)
      File.write("damaged.zip", damaged)
      File.write("empty.zip", "")
      File.open("odd.zip", "w") do |file|
        Compress::Zip::Writer.open(file) do |zip|
          zip.add("manifest.json", %({"files":[]}))
          zip.add("audit_log.ndjson", %({"seq":"one"}))
        end
      end

      {"damaged.zip", "empty.zip", "odd.zip"}.each do |name|
        result = CliSpec.run("verify-bundle", name, "--integrity-only")
        result.output.should contain "it cannot be read"
        result.code.should eq 2
      end
    end
  end
end
