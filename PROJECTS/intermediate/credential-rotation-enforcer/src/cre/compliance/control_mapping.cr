# ===================
# ©AngelaMos | 2026
# control_mapping.cr
#
# Which controls of a framework an audit event is evidence for
#
# An event stands only under controls that it proves by itself. The numbers are
# those of PCI DSS v4.0.1 and ISO/IEC 27001:2022. Earlier editions number their
# controls differently.
#
# Key exports:
#   ControlMapping - for returns the table of a framework, frameworks the names
#
# Connects to:
#   bundle.cr - writes the table of the chosen framework into a bundle
#   export.cr - takes only these names for --framework
# ===================

module CRE::Compliance
  module ControlMapping
    SOC2 = {
      "rotation.completed"      => ["CC6.1", "CC6.6"],
      "rotation.failed"         => ["CC6.6", "CC7.2"],
      "rotation.step.completed" => ["CC6.1"],
      "rotation.step.failed"    => ["CC6.6", "CC7.2"],
      "policy.violation"        => ["CC6.1", "CC7.2"],
      "audit.batch.sealed"      => ["CC4.1", "CC7.1"],
      "secret.read"             => ["CC6.1", "CC7.2"],
      "alert.raised"            => ["CC7.2"],
    }

    PCI_DSS = {
      "rotation.completed" => ["8.3.9", "8.6.3"],
      "rotation.failed"    => ["8.3.9", "10.2.1"],
      "policy.violation"   => ["8.6.3", "10.2.1"],
      "secret.read"        => ["10.2.1"],
      "audit.batch.sealed" => ["10.3.2", "10.3.4"],
    }

    ISO27001 = {
      "rotation.completed" => ["A.5.16", "A.5.17"],
      "rotation.failed"    => ["A.5.17", "A.8.5"],
      "policy.violation"   => ["A.5.18"],
      "secret.read"        => ["A.5.17", "A.8.15"],
      "audit.batch.sealed" => ["A.8.15"],
    }

    HIPAA = {
      "rotation.completed" => ["164.308(a)(5)(ii)(D)"],
      "rotation.failed"    => ["164.308(a)(5)(ii)(D)", "164.308(a)(6)(ii)"],
      "policy.violation"   => ["164.308(a)(5)(ii)(D)"],
      "secret.read"        => ["164.312(b)"],
      "audit.batch.sealed" => ["164.312(b)"],
    }

    BY_FRAMEWORK = {"soc2" => SOC2, "pci_dss" => PCI_DSS, "iso27001" => ISO27001, "hipaa" => HIPAA}

    def self.for(framework : String) : Hash(String, Array(String))
      BY_FRAMEWORK[framework]? || raise ArgumentError.new("unknown framework: #{framework} (valid: #{frameworks.join(", ")})")
    end

    def self.frameworks : Array(String)
      BY_FRAMEWORK.keys
    end
  end
end
