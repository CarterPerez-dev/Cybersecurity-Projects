# ===================
# ©AngelaMos | 2026
# export_spec.cr
#
# Tests for 'cre export'
#
# Tests:
#   The bundle is signed and has the public key in it
#   Without a signing key nothing is written unless --allow-unsigned is given
#   It warns when no batch was ever sealed
#   Every framework in its help can be named
#   No database, an empty log or an unknown framework leaves no file behind
#
# Connects to:
#   export.cr - the code under test
#   verify_bundle.cr - rejects the bundle that came with the warning
#   cli.cr (support) - writes the log and runs cre
# ===================

require "compress/zip"
require "../../../spec_helper"
require "../../../support/cli"

private SIGNED = {"CRE_SIGNING_KEY_HEX" => CliSpec::SIGNING_KEY_HEX}

private def entries_of(path : String) : Array(String)
  Compress::Zip::File.open(path, &.entries.map(&.filename))
end

describe CRE::Cli::Commands::Export do
  it "signs the bundle and puts the public key in it" do
    CliSpec.workspace(SIGNED) do
      CliSpec.write_audit_log
      CliSpec.run("export", "--db=sqlite:cre.db", "--out=e.zip").code.should eq 0
      entries_of("e.zip").should contain "manifest.sig"
      entries_of("e.zip").should contain "public_key.pem"
    end
  end

  it "needs the signing key unless an unsigned bundle is asked for" do
    CliSpec.workspace do |directory|
      CliSpec.write_audit_log
      result = CliSpec.run("export", "--out=e.zip")
      result.code.should eq 78
      result.errors.should contain "CRE_SIGNING_KEY_HEX"
      File.exists?("#{directory}/e.zip").should be_false

      CliSpec.run("export", "--out=e.zip", "--allow-unsigned").code.should eq 0
      entries_of("e.zip").should_not contain "manifest.sig"
    end
  end

  it "says when a bundle will be rejected because no batch was ever sealed" do
    CliSpec.workspace(SIGNED) do
      CliSpec.write_audit_log
      CliSpec.run("export", "--out=e.zip").output.should_not contain "warning"

      CliSpec.tamper("DELETE FROM audit_batches")
      CliSpec.run("export", "--out=e.zip").output.should contain "warning: no batch"
      CliSpec.run("verify-bundle", "e.zip").code.should eq 2
    end
  end

  it "stops on a database that does not exist and writes nothing" do
    CliSpec.workspace(SIGNED) do |directory|
      CliSpec.run("export", "--out=e.zip").code.should eq 78
      Dir.children(directory).should be_empty
    end
  end

  it "does not write evidence for an empty log" do
    CliSpec.workspace(SIGNED) do
      CliSpec.with_database { }
      CliSpec.run("export", "--out=e.zip").code.should eq 1
      File.exists?("e.zip").should be_false
    end
  end

  it "leaves no file behind for a framework it does not know" do
    CliSpec.workspace(SIGNED) do
      CliSpec.write_audit_log
      CliSpec.run("export", "--framework=made-up", "--out=e.zip").code.should eq 64
      File.exists?("e.zip").should be_false
    end
  end

  it "takes the name of every framework, in capital letters too" do
    CliSpec.workspace(SIGNED) do
      CliSpec.write_audit_log
      CRE::Compliance::ControlMapping.frameworks.each do |framework|
        CliSpec.run("export", "--framework=#{framework.upcase}", "--out=e.zip").code.should eq 0
      end
      CliSpec.run("export", "--help").output.should contain CRE::Compliance::ControlMapping.frameworks.join('|')
    end
  end
end
