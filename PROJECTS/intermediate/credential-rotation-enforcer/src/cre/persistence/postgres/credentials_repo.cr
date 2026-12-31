# ===================
# ©AngelaMos | 2026
# credentials_repo.cr
#
# The credentials table in Postgres
#
# Ids and tags are uuid and jsonb in the table and travel as text. update sets
# updated_at to the current time and leaves kind, external_id and created_at as
# they are.
#
# Connects to:
#   repos.cr - CredentialsRepo also sorts out the rows that do not parse
#   postgres_persistence.cr - creates it
#   credential.cr - what a row becomes
# ===================

require "db"
require "json"
require "uuid"
require "../repos"
require "../../domain/credential"

module CRE::Persistence::Postgres
  class CredentialsRepo < CRE::Persistence::CredentialsRepo
    SELECT_COLS = "id::text, external_id, kind, name, tags::text, current_version_id::text, pending_version_id::text, previous_version_id::text, created_at, updated_at, last_rotated_at"

    def initialize(@db : DB::Database)
    end

    def insert(c : Domain::Credential) : Nil
      @db.exec(
        "INSERT INTO credentials (id, external_id, kind, name, tags, current_version_id, pending_version_id, previous_version_id, created_at, updated_at, last_rotated_at) VALUES ($1::uuid, $2, $3, $4, $5::jsonb, $6::uuid, $7::uuid, $8::uuid, $9, $10, $11)",
        c.id.to_s, c.external_id, c.kind.to_s, c.name,
        c.tags.to_json,
        c.current_version_id.try(&.to_s),
        c.pending_version_id.try(&.to_s),
        c.previous_version_id.try(&.to_s),
        c.created_at, c.updated_at, c.last_rotated_at,
      )
    end

    def update(c : Domain::Credential) : Nil
      @db.exec(
        "UPDATE credentials SET name = $1, tags = $2::jsonb, current_version_id = $3::uuid, pending_version_id = $4::uuid, previous_version_id = $5::uuid, updated_at = $6, last_rotated_at = $7 WHERE id = $8::uuid",
        c.name, c.tags.to_json,
        c.current_version_id.try(&.to_s),
        c.pending_version_id.try(&.to_s),
        c.previous_version_id.try(&.to_s),
        Time.utc, c.last_rotated_at, c.id.to_s,
      )
    end

    def find(id : UUID) : Domain::Credential?
      @db.query_one?("SELECT #{SELECT_COLS} FROM credentials WHERE id = $1::uuid", id.to_s) do |rs|
        read_credential(UUID.new(rs.read(String)), rs)
      end
    end

    def find_by_external(kind : Domain::CredentialKind, external_id : String) : Domain::Credential?
      @db.query_one?("SELECT #{SELECT_COLS} FROM credentials WHERE kind = $1 AND external_id = $2", kind.to_s, external_id) do |rs|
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
        created_at: rs.read(Time),
        updated_at: rs.read(Time),
        last_rotated_at: rs.read(Time?),
      )
    end
  end
end
