# ===================
# ©AngelaMos | 2026
# audit_spec.cr
#
# Tests for 'cre audit verify' and 'cre audit public-key'
#
# Tests:
#   An intact log passes, and a batch that is missing or does not fit is named
#   The end and the root of the last batch are printed
#   A log with batches of two signing keys needs both public keys, in order
#   A replaced seed has to be in CRE_HMAC_KEY_HEX_PREVIOUS
#   A backup stays as it is, and a missing database is not created
#   An empty log fails without --allow-empty, and a malformed key with 78
#   public-key prints the key that belongs to CRE_SIGNING_KEY_HEX
#
# Connects to:
#   audit.cr - the code under test
#   cli.cr (support) - writes the log, and changes it without its triggers
# ===================

require "digest/sha256"
require "../../../spec_helper"
require "../../../support/cli"

private KEYED = {"CRE_HMAC_KEY_HEX" => CliSpec::HMAC_KEY_HEX}

describe CRE::Cli::Commands::Audit do
  describe "verify" do
    it "checks all three layers and reports how many entries it read" do
      CliSpec.workspace(KEYED.merge({"CRE_AUDIT_PUBLIC_KEY_HEX" => CliSpec.signer.public_key.hexstring})) do
        CliSpec.write_audit_log
        result = CliSpec.run("audit", "verify", "--db=sqlite:cre.db")
        result.code.should eq 0
        result.output.should contain "Merkle batches: OK"
        result.output.should contain "3 entries"
      end
    end

    {
      "every batch is gone"                     => {"DELETE FROM audit_batches", "no signed batch covers this log"},
      "the first batch is gone"                 => {"DELETE FROM audit_batches WHERE start_seq = 1", "expected a batch from seq 1 on, found [4..6]"},
      "a batch in the middle is gone"           => {"DELETE FROM audit_batches WHERE start_seq = 4", "expected a batch from seq 4 on, found [7..9]"},
      "the entries of the last batch are gone"  => {"DELETE FROM audit_events WHERE seq > 6", "the log ends at seq 6, before the batch [7..9] does"},
      "some entries of the last batch are gone" => {"DELETE FROM audit_events WHERE seq > 8", "the log ends at seq 8, before the batch [7..9] does"},
      "a batch reaches into the one before it"  => {"UPDATE audit_batches SET start_seq = 3 WHERE start_seq = 4", "expected a batch from seq 4 on, found [3..6]"},
    }.each do |damage, (sql, reason)|
      it "fails when #{damage}" do
        CliSpec.workspace(KEYED.merge({"CRE_AUDIT_PUBLIC_KEY_HEX" => CliSpec.signer.public_key.hexstring})) do
          3.times { CliSpec.write_audit_log }
          CliSpec.run("audit", "verify").code.should eq 0

          CliSpec.tamper(sql)

          result = CliSpec.run("audit", "verify")
          result.code.should eq 2
          result.output.should contain "hash chain: OK"
          result.output.should contain "HMAC ratchet: OK"
          result.output.should contain "Merkle batches: FAILED (#{reason})"
        end
      end
    end

    it "prints where the last batch ends and its root, to compare with a copy kept elsewhere" do
      CliSpec.workspace(KEYED.merge({"CRE_AUDIT_PUBLIC_KEY_HEX" => CliSpec.signer.public_key.hexstring})) do
        2.times { CliSpec.write_audit_log }
        root = nil
        CliSpec.with_database do |persist|
          root = persist.audit.all_batches.last.merkle_root.hexstring
          CRE::Audit::AuditLog.new(persist, CliSpec::HMAC_KEY_HEX.hexbytes).append("e", "s", nil, {"k" => "v"})
        end

        CliSpec.run("audit", "verify").output.should contain "sealed up to seq 6, root #{root}"
      end
    end

    it "accepts a list of public keys that ends with one that was not used yet" do
      CliSpec.workspace(KEYED) do
        CliSpec.write_audit_log
        CliSpec.publish_keys("keys.hex", CliSpec.signer, CliSpec.next_signer)
        CliSpec.run("audit", "verify", "--public-key=keys.hex").code.should eq 0
      end
    end

    describe "after the signing key was changed" do
      it "checks every batch when it knows both public keys, from a file or from the variable" do
        CliSpec.workspace(KEYED) do
          CliSpec.write_audit_log
          2.times { CliSpec.write_audit_log(signer: CliSpec.next_signer) }

          CliSpec.publish_keys("keys.hex", CliSpec.signer, CliSpec.next_signer)
          result = CliSpec.run("audit", "verify", "--public-key=keys.hex")
          result.output.should contain "Merkle batches: OK (sealed up to seq 9"
          result.code.should eq 0

          ENV["CRE_AUDIT_PUBLIC_KEY_HEX"] = File.read("keys.hex").split.join(", ")
          CliSpec.run("audit", "verify").code.should eq 0
        end
      end

      it "names the first batch whose key it does not know" do
        CliSpec.workspace(KEYED) do
          CliSpec.write_audit_log
          CliSpec.write_audit_log(signer: CliSpec.next_signer)

          CliSpec.publish_keys("old.hex", CliSpec.signer)
          result = CliSpec.run("audit", "verify", "--public-key=old.hex")
          result.code.should eq 2
          result.output.should contain "Merkle batches: FAILED (signature invalid on [4..6], which names signing key 2)"

          CliSpec.publish_keys("new.hex", CliSpec.next_signer)
          result = CliSpec.run("audit", "verify", "--public-key=new.hex")
          result.code.should eq 2
          result.output.should contain "Merkle batches: FAILED (signature invalid on [1..3], which names signing key 1)"
        end
      end

      it "does not accept a batch that is signed with the replaced key once the new one was used" do
        CliSpec.workspace(KEYED) do
          {CliSpec.signer, CliSpec.next_signer, CliSpec.signer}.each { |signer| CliSpec.write_audit_log(signer: signer) }
          CliSpec.publish_keys("keys.hex", CliSpec.signer, CliSpec.next_signer)

          result = CliSpec.run("audit", "verify", "--public-key=keys.hex")
          result.code.should eq 2
          result.output.should contain "signature invalid on [7..9]"
        end
      end
    end

    it "does not skip the batches when the key file is empty" do
      CliSpec.workspace(KEYED) do
        CliSpec.write_audit_log
        File.write("empty.hex", "\n")
        result = CliSpec.run("audit", "verify", "--public-key=empty.hex")
        result.code.should eq 78
        result.output.should contain "empty.hex"
      end
    end

    it "reads the database that DATABASE_URL names" do
      CliSpec.workspace(KEYED.merge({"DATABASE_URL" => "sqlite:log.db"})) do
        CliSpec.write_audit_log("log.db")
        CliSpec.run("audit", "verify").code.should eq 0
        CliSpec.tamper("UPDATE audit_events SET actor = 'nobody' WHERE seq = 2", "log.db")
        CliSpec.run("audit", "verify").code.should eq 2
      end
    end

    it "reads a backup in a place where nothing may be written, and leaves it as it is" do
      CliSpec.workspace(KEYED) do
        CliSpec.write_audit_log
        Dir.mkdir("archive")
        CliSpec.with_database(&.db.exec("VACUUM INTO 'archive/backup.db'"))
        File.chmod("archive/backup.db", 0o444)
        File.chmod("archive", 0o555)
        checksum = Digest::SHA256.new.file("archive/backup.db").hexfinal

        CliSpec.run("audit", "verify", "--db=archive/backup.db").code.should eq 0

        Digest::SHA256.new.file("archive/backup.db").hexfinal.should eq checksum
      ensure
        File.chmod("archive", 0o755)
      end
    end

    it "stops on a database that does not exist and does not create it" do
      CliSpec.workspace(KEYED) do |directory|
        CliSpec.run("audit", "verify").code.should eq 78
        Dir.children(directory).should be_empty
      end
    end

    it "does not call an empty log valid unless it is told to expect one" do
      CliSpec.workspace(KEYED) do
        CliSpec.with_database { }
        CliSpec.run("audit", "verify").code.should eq 2
        CliSpec.run("audit", "verify", "--allow-empty").code.should eq 0
      end
    end

    it "accepts entries signed with a replaced seed when CRE_HMAC_KEY_HEX_PREVIOUS names it" do
      current = "44" * 32
      CliSpec.workspace({"CRE_HMAC_KEY_HEX" => current}) do
        CliSpec.write_audit_log
        CliSpec.with_database do |persist|
          CRE::Audit::AuditLog.new(persist, current.hexbytes).append("e", "s", nil, {"k" => "v"})
        end

        CliSpec.run("audit", "verify").code.should eq 2
        ENV["CRE_HMAC_KEY_HEX_PREVIOUS"] = CliSpec::HMAC_KEY_HEX
        CliSpec.run("audit", "verify").code.should eq 0
      end
    end

    it "treats a malformed key as a configuration error, not as a broken log" do
      CliSpec.workspace(KEYED) do
        CliSpec.write_audit_log
        File.write("key.hex", "not a key")
        result = CliSpec.run("audit", "verify", "--public-key=key.hex")
        result.code.should eq 78
        result.output.should contain "key.hex"
      end
    end
  end

  describe "public-key" do
    it "prints the key that batches and bundles verify under" do
      CliSpec.workspace({"CRE_SIGNING_KEY_HEX" => CliSpec::SIGNING_KEY_HEX}) do
        result = CliSpec.run("audit", "public-key")
        result.code.should eq 0
        result.output.should eq "#{CliSpec.signer.public_key.hexstring}\n"
      end
    end

    it "needs the signing key" do
      CliSpec.workspace { CliSpec.run("audit", "public-key").code.should eq 78 }
    end
  end
end
