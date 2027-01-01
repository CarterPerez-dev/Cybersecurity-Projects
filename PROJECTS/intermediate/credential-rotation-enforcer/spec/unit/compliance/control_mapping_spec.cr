# ===================
# ©AngelaMos | 2026
# control_mapping_spec.cr
#
# Tests for the tables that map audit events to controls
#
# One test searches src/ for the event types that cre writes. It only finds
# those that stand as a literal behind .append(, so a new type has to be written
# like that.
#
# Tests:
#   SOC 2 and PCI DSS have the expected controls
#   Every framework covers the reading of a stored secret
#   No table names an event type that cre never writes
#   An unknown framework is an error
#
# Connects to:
#   control_mapping.cr - the code under test
#   audit_subscriber.cr, secret.cr - where the event types are found
# ===================

require "../../spec_helper"
require "../../../src/cre/compliance/control_mapping"

describe CRE::Compliance::ControlMapping do
  it "maps SOC2 controls" do
    map = CRE::Compliance::ControlMapping.for("soc2")
    map["rotation.completed"].should contain "CC6.1"
    map["rotation.completed"].should contain "CC6.6"
    map["policy.violation"].should eq ["CC6.1", "CC7.2"]
    map["audit.batch.sealed"].should contain "CC4.1"
  end

  it "maps PCI DSS controls by their v4.0.1 numbers" do
    map = CRE::Compliance::ControlMapping.for("pci_dss")
    map["rotation.completed"].should contain "8.3.9"
    map["audit.batch.sealed"].should eq ["10.3.2", "10.3.4"]
  end

  it "maps the reading of a stored secret in every framework" do
    CRE::Compliance::ControlMapping.frameworks.each do |framework|
      CRE::Compliance::ControlMapping.for(framework).keys.should contain "secret.read"
    end
  end

  it "cites only event types that cre writes to the audit log" do
    written = Dir.glob("src/**/*.cr").flat_map { |path| File.read(path).scan(/\.append\("([a-z.]+)"/).map(&.[1]) }
    CRE::Compliance::ControlMapping.frameworks.each do |framework|
      (CRE::Compliance::ControlMapping.for(framework).keys - written).should be_empty
    end
  end

  it "raises on unknown framework" do
    expect_raises(ArgumentError) { CRE::Compliance::ControlMapping.for("not-real") }
  end

  it "lists frameworks" do
    CRE::Compliance::ControlMapping.frameworks.should contain "soc2"
    CRE::Compliance::ControlMapping.frameworks.should contain "pci_dss"
  end
end
