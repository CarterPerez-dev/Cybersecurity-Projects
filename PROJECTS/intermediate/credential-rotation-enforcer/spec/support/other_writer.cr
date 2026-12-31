# ===================
# ©AngelaMos | 2026
# other_writer.cr
#
# Second connection that tries to write while cre holds the audit log
#
# An OtherWriter can stand for a value in the payload of an entry. The append of
# AuditLog serializes the payload while it holds the log, and to_json uses that
# moment to ask SQLite for a write lock of its own. error keeps the answer.
#
# Connects to:
#   audit_log_spec.cr - puts one into the payload of an entry
#   batch_sealer_spec.cr - calls write while a batch is being signed
# ===================

require "db"
require "json"
require "sqlite3"

class OtherWriter
  getter error : String?

  def initialize(@path : String)
  end

  def write : Nil
    DB.connect("sqlite3:#{@path}", &.exec("BEGIN IMMEDIATE"))
  rescue ex
    @error = ex.message
  end

  def to_json(json : JSON::Builder) : Nil
    write
    json.string("value")
  end
end
