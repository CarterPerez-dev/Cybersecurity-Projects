# ===================
# ©AngelaMos | 2026
# canonical.cr
#
# JSON record of an audit entry, the text that its hash covers
#
# Apart from the previous hash, the hash of an entry covers this text and no
# column. So the record repeats event_id, occurred_at, event_type, actor and
# target_id, and covers? compares them with the columns. A column added to
# audit_events is protected only once build writes it and covers? compares it.
# Records without a format number are from earlier versions and lack event_id
# and occurred_at, so these two are not compared for them.
#
# Key exports:
#   Canonical - build, covers? and timestamp
#
# Connects to:
#   audit_log.cr - stores the record of each entry and checks it again
#   verify_bundle.cr - checks the rows of an exported bundle
#   bundle.cr - exports occurred_at in the format of the record
# ===================

require "json"
require "uuid"
require "../persistence/repos"

module CRE::Audit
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
