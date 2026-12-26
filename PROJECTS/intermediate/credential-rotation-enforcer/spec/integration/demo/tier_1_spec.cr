# ===================
# ©AngelaMos | 2026
# tier_1_spec.cr
# ===================

require "../../spec_helper"
require "../../../src/cre/demo/tier_1"

describe CRE::Demo::Tier1 do
  it "finds an overdue credential, rotates it and verifies the audit log" do
    io = IO::Memory.new
    code = CRE::Demo::Tier1.run(io)
    code.should eq 0

    out = CRE::Tui::Ansi.strip(io.to_s)
    out.should contain "Tier 1 demo"
    out.should contain "policy 'rotate-monthly' violated: credential exceeded max_age"
    out.should contain "rotation completed"
    out.should contain "6 audit events, hash chain valid"
    before, after = out.scan(/^  API_KEY=(\S+)/m).map(&.[1])
    before.should eq "oldvalue-aaa"
    after.should_not eq before
    out.scan("OTHER=keep").size.should eq 2
  end
end
