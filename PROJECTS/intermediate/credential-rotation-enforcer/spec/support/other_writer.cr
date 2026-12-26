# ===================
# ©AngelaMos | 2026
# other_writer.cr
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

  # AuditLog#append serializes its payload while it holds the log, so a payload value is a place
  # from which another writer can get in between.
  def to_json(json : JSON::Builder) : Nil
    write
    json.string("value")
  end
end
