# ===================
# ©AngelaMos | 2026
# canonical.cr
# ===================

require "json"
require "uuid"
require "../persistence/repos"

module CRE::Audit
  # The record that content_hash covers. It repeats every plain column, so a column added to
  # audit_events is protected only once it is written here and compared in covers?.
  module Canonical
    FORMAT = 2

    def self.build(event_id : UUID, occurred_at : Time, event_type : String, actor : String, target_id : UUID?, payload : Hash) : String
      {
        format:      FORMAT,
        event_id:    event_id.to_s,
        occurred_at: timestamp(occurred_at),
        event_type:  event_type,
        actor:       actor,
        target_id:   target_id.try(&.to_s),
        payload:     payload,
      }.to_json
    end

    # A record without a format number carries no event_id or occurred_at, so for such a record
    # those two columns are not checked.
    def self.covers?(entry : Persistence::AuditEntry) : Bool
      record = JSON.parse(entry.payload).as_h?
      return false if record.nil?
      return false unless record["event_type"]? == entry.event_type
      return false unless record["actor"]? == entry.actor
      return false unless record["target_id"]? == entry.target_id.try(&.to_s)
      return true unless record.has_key?("format")

      record["format"] == FORMAT &&
        record["event_id"]? == entry.event_id.to_s &&
        record["occurred_at"]? == timestamp(entry.occurred_at)
    rescue JSON::ParseException
      false
    end

    def self.timestamp(time : Time) : String
      time.to_rfc3339(fraction_digits: 6)
    end
  end
end
