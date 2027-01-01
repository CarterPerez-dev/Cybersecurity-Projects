# ===================
# ©AngelaMos | 2026
# credentials_repo.cr
#
# The credentials table in SQLite
#
# Times are stored as RFC 3339 text in whole seconds, and tags as JSON text.
# update sets updated_at to the current time and leaves kind, external_id and
# created_at as they are.
#
# Connects to:
#   repos.cr - CredentialsRepo also sorts out the rows that do not parse
#   sqlite_persistence.cr - creates it
#   credential.cr - what a row becomes
# ===================

require "db"
require "json"
require "uuid"
require "../repos"
require "../../domain/credential"

module CRE::Persistence::Sqlite
  class CredentialsRepo < CRE::Persistence::CredentialsRepo
    SELECT_COLS = "id, external_id, kind, name, tags, current_version_id, pending_version_id, previous_version_id, created_at, updated_at, last_rotated_at"

    def initialize(@db : DB::Database)
    end

    def insert(c : Domain::Credential) : Nil
      @db.exec(
        "INSERT INTO credentials (id, external_id, kind, name, tags, current_version_id, pending_version_id, previous_version_id, created_at, updated_at, last_rotated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        c.id.to_s, c.external_id, c.kind.to_s, c.name,
        c.tags.to_json,
        c.current_version_id.try(&.to_s),
        c.pending_version_id.try(&.to_s),
        c.previous_version_id.try(&.to_s),
        c.created_at.to_rfc3339, c.updated_at.to_rfc3339,
        c.last_rotated_at.try(&.to_rfc3339),
      )
    end

    def update(c : Domain::Credential) : Nil
      @db.exec(
        "UPDATE credentials SET name = ?, tags = ?, current_version_id = ?, pending_version_id = ?, previous_version_id = ?, updated_at = ?, last_rotated_at = ? WHERE id = ?",
        c.name, c.tags.to_json,
        c.current_version_id.try(&.to_s),
        c.pending_version_id.try(&.to_s),
        c.previous_version_id.try(&.to_s),
        Time.utc.to_rfc3339,
        c.last_rotated_at.try(&.to_rfc3339),
        c.id.to_s,
      )
    end

    def find(id : UUID) : Domain::Credential?
      @db.query_one?("SELECT #{SELECT_COLS} FROM credentials WHERE id = ?", id.to_s) do |rs|
        read_credential(UUID.new(rs.read(String)), rs)
      end
    end

    def find_by_external(kind : Domain::CredentialKind, external_id : String) : Domain::Credential?
      @db.query_one?("SELECT #{SELECT_COLS} FROM credentials WHERE kind = ? AND external_id = ?", kind.to_s, external_id) do |rs|
        read_credential(UUID.new(rs.read(String)), rs)
      end
    end

    def all : Array(Domain::Credential)
      @db.query("SELECT #{SELECT_COLS} FROM credentials") { |rs| readable(rs) }
    end

    def unreadable : Array(UnreadableRow)
      @db.query("SELECT #{SELECT_COLS} FROM credentials") { |rs| unreadable_among(rs) }
    end

    private def read_credential(id : UUID, rs : DB::ResultSet) : Domain::Credential
      Domain::Credential.new(
        id: id,
        external_id: rs.read(String),
        kind: Domain::CredentialKind.parse(rs.read(String)),
        name: rs.read(String),
        tags: Hash(String, String).from_json(rs.read(String)),
        current_version_id: rs.read(String?).try { |s| UUID.new(s) },
        pending_version_id: rs.read(String?).try { |s| UUID.new(s) },
        previous_version_id: rs.read(String?).try { |s| UUID.new(s) },
        created_at: Time.parse_rfc3339(rs.read(String)),
        updated_at: Time.parse_rfc3339(rs.read(String)),
        last_rotated_at: rs.read(String?).try { |s| Time.parse_rfc3339(s) },
      )
    end
  end
end
