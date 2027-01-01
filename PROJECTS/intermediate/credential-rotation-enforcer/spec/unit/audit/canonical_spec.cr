# ===================
# ©AngelaMos | 2026
# canonical_spec.cr
#
# Tests for the record that the hash of an audit entry covers
#
# Columns that differ from their record are tested in audit_log_spec.cr.
#
# Tests:
#   A record covers an entry whose columns match it
#   A record in an unknown format does not
#   Neither does text that is no JSON object
#
# Connects to:
#   canonical.cr - the code under test
# ===================

require "../../spec_helper"
require "../../../src/cre/audit/canonical"

private EVENT_ID    = UUID.new("0b7e3c52-6d1f-4a53-9b61-2f0c8a4d9e10")
private OCCURRED_AT = Time.utc(2026, 1, 2, 3, 4, 5, nanosecond: 678_901_000)
private FORMAT      = CRE::Audit::Canonical::FORMAT

private def entry_with(payload : String) : CRE::Persistence::AuditEntry
  CRE::Persistence::AuditEntry.new(
    seq: 1_i64, event_id: EVENT_ID, occurred_at: OCCURRED_AT,
    event_type: "rotation.completed", actor: "system", target_id: nil, payload: payload,
    prev_hash: Bytes.new(32), content_hash: Bytes.new(32), hmac: Bytes.new(32), hmac_key_version: 1,
  )
end

describe CRE::Audit::Canonical do
  it "covers an entry whose columns match its record" do
    text = CRE::Audit::Canonical.build(EVENT_ID, OCCURRED_AT, "rotation.completed", "system", nil, {"rotation_id" => "r-1"})
    CRE::Audit::Canonical.covers?(entry_with(text)).should be_true
  end

  it "does not vouch for a record in a format it does not know" do
    text = CRE::Audit::Canonical.build(EVENT_ID, OCCURRED_AT, "rotation.completed", "system", nil, {"rotation_id" => "r-1"})
    newer = text.sub(%("format":#{FORMAT}), %("format":#{FORMAT + 1}))
    newer.should_not eq text
    CRE::Audit::Canonical.covers?(entry_with(newer)).should be_false
  end

  it "does not vouch for text that is not a JSON object" do
    ["", "rotation.completed", "[1]"].each do |text|
      CRE::Audit::Canonical.covers?(entry_with(text)).should be_false
    end
  end
end
