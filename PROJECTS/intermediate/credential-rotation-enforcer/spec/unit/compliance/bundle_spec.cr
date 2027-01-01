# ===================
# ©AngelaMos | 2026
# bundle_spec.cr
#
# Tests for the files in an evidence bundle
#
# What a signature is worth is tested in export_spec.cr and
# verify_bundle_spec.cr.
#
# Tests:
#   The ZIP has the log, the batches, the mapping, a manifest and a README
#   The manifest names the framework and every other file, with its SHA-256
#   The log is the one from when the bundle was created, not when it is written
#   The mapping is the one of the chosen framework
#
# Connects to:
#   bundle.cr - the code under test
#   audit_log.cr - writes the entries
#   sqlite_persistence.cr - keeps them in memory
# ===================

require "../../spec_helper"
require "compress/zip"
require "digest/sha256"
require "../../../src/cre/compliance/bundle"
require "../../../src/cre/audit/audit_log"
require "../../../src/cre/persistence/sqlite/sqlite_persistence"

private def fresh_persistence
  persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
  persist.migrate!
  persist
end

describe CRE::Compliance::Bundle do
  it "writes a zip with required files" do
    persist = fresh_persistence
    log = CRE::Audit::AuditLog.new(persist, Bytes.new(32, 0_u8), 1, 1024)
    log.append("rotation.completed", "system", UUID.random, {"k" => "v"})
    log.append("policy.violation", "system", UUID.random, {"r" => "stale"})

    out_path = File.tempname("evidence", ".zip")
    bundle = CRE::Compliance::Bundle.new(persist, "soc2")
    bundle.write(out_path)

    File.exists?(out_path).should be_true

    names = [] of String
    Compress::Zip::File.open(out_path) do |zip|
      zip.entries.each { |e| names << e.filename }
    end

    names.should contain "audit_log.ndjson"
    names.should contain "audit_batches.json"
    names.should contain "control_mapping.json"
    names.should contain "manifest.json"
    names.should contain "README.md"
  ensure
    File.delete(out_path) if out_path && File.exists?(out_path)
    persist.try(&.close)
  end

  {"an unsigned" => nil, "a signed" => CRE::Audit::Signing::Ed25519Signer.new(Bytes.new(32, 3_u8))}.each do |kind, signer|
    it "manifest.json lists every other file of #{kind} bundle with its sha256 and size" do
      persist = fresh_persistence
      log = CRE::Audit::AuditLog.new(persist, Bytes.new(32, 0_u8), 1, 1024)
      log.append("test", "system", nil, {"x" => "y"})

      out_path = File.tempname("evidence-m", ".zip")
      CRE::Compliance::Bundle.new(persist, "soc2", signer).write(out_path)

      files = Compress::Zip::File.open(out_path, &.entries.to_h { |entry| {entry.filename, entry.open(&.gets_to_end)} })
      manifest = JSON.parse(files.delete("manifest.json").not_nil!)
      files.delete("manifest.sig").nil?.should eq signer.nil?

      manifest["framework"].as_s.should eq "soc2"
      listed = manifest["files"].as_a.map { |file| {file["name"].as_s, file["sha256"].as_s, file["size"].as_i} }
      listed.sort!.should eq files.map { |name, content| {name, Digest::SHA256.hexdigest(content), content.bytesize} }.sort!
    ensure
      File.delete(out_path) if out_path && File.exists?(out_path)
      persist.try(&.close)
    end
  end

  it "has the log as it was when the bundle was created, and needs no database to be written" do
    persist = fresh_persistence
    log = CRE::Audit::AuditLog.new(persist, Bytes.new(32, 0_u8), 1, 1024)
    log.append("first", "system", nil, {"x" => "y"})
    bundle = CRE::Compliance::Bundle.new(persist, "soc2")
    log.append("second", "system", nil, {"x" => "y"})
    persist.close

    out_path = File.tempname("evidence-l", ".zip")
    bundle.write(out_path)

    entries = Compress::Zip::File.open(out_path, &.["audit_log.ndjson"].open(&.gets_to_end))
    entries.lines.map { |line| JSON.parse(line)["event_type"] }.should eq ["first"]
  ensure
    File.delete(out_path) if out_path && File.exists?(out_path)
  end

  it "control_mapping.json carries the right framework controls" do
    persist = fresh_persistence
    out_path = File.tempname("evidence-cm", ".zip")
    CRE::Compliance::Bundle.new(persist, "pci_dss").write(out_path)

    cm = ""
    Compress::Zip::File.open(out_path) do |zip|
      cm = zip.entries.find!(&.filename.==("control_mapping.json")).open(&.gets_to_end)
    end

    parsed = JSON.parse(cm)
    parsed["rotation.completed"].as_a.map(&.as_s).should contain "8.3.9"
  ensure
    File.delete(out_path) if out_path && File.exists?(out_path)
    persist.try(&.close)
  end
end
