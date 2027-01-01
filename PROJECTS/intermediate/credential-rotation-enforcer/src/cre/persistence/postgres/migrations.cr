# ===================
# ©AngelaMos | 2026
# migrations.cr
#
# The schema of the Postgres database, step by step
#
# Each step runs once, in one transaction with its number. run looks first and
# writes only if a step is missing, so a role that may not change the schema
# can still open a database that is up to date. Step 5 stores the audit payload
# as json, because content_hash covers its exact text and jsonb reorders keys.
# Indexes spell a state as RotationState#to_s does: Postgres compares by case.
#
# Key exports:
#   MIGRATIONS - all steps in order
#   run - applies the missing ones, or raises SchemaError without the rights
#
# Connects to:
#   postgres_persistence.cr - migrate! calls run
#   persistence.cr - has SchemaError
# ===================

require "db"
require "pg"
require "../persistence"

module CRE::Persistence::Postgres
  module Migrations
    record Step, version : Int32, statements : Array(String)

    MIGRATIONS = [
      Step.new(1, [
        <<-SQL,
          CREATE TABLE IF NOT EXISTS credentials (
            id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            external_id         TEXT NOT NULL,
            kind                TEXT NOT NULL,
            name                TEXT NOT NULL,
            tags                JSONB NOT NULL DEFAULT '{}'::jsonb,
            current_version_id  UUID,
            pending_version_id  UUID,
            previous_version_id UUID,
            created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
            updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
            UNIQUE (kind, external_id)
          )
          SQL
        "CREATE INDEX IF NOT EXISTS credentials_tags_gin ON credentials USING gin (tags jsonb_path_ops)",
        <<-SQL,
          CREATE TABLE IF NOT EXISTS credential_versions (
            id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            credential_id UUID NOT NULL REFERENCES credentials(id),
            ciphertext    BYTEA NOT NULL,
            dek_wrapped   BYTEA NOT NULL,
            kek_version   INT NOT NULL,
            algorithm_id  SMALLINT NOT NULL,
            metadata      JSONB NOT NULL DEFAULT '{}'::jsonb,
            generated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
            revoked_at    TIMESTAMPTZ
          )
          SQL
        <<-SQL,
          CREATE TABLE IF NOT EXISTS rotations (
            id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            credential_id   UUID NOT NULL REFERENCES credentials(id),
            rotator_kind    TEXT NOT NULL,
            state           TEXT NOT NULL,
            started_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
            completed_at    TIMESTAMPTZ,
            step_outcomes   JSONB NOT NULL DEFAULT '{}'::jsonb,
            failure_reason  TEXT
          )
          SQL
        <<-SQL,
          CREATE INDEX IF NOT EXISTS rotations_in_flight
            ON rotations(state)
            WHERE state NOT IN ('completed','failed','aborted','inconsistent')
          SQL
        <<-SQL,
          CREATE TABLE IF NOT EXISTS audit_events (
            seq               BIGSERIAL PRIMARY KEY,
            event_id          UUID UNIQUE NOT NULL DEFAULT gen_random_uuid(),
            occurred_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
            event_type        TEXT NOT NULL,
            actor             TEXT NOT NULL,
            target_id         UUID,
            payload           JSONB NOT NULL,
            prev_hash         BYTEA NOT NULL,
            content_hash      BYTEA NOT NULL,
            hmac              BYTEA NOT NULL,
            hmac_key_version  INT NOT NULL
          )
          SQL
        <<-SQL,
          CREATE TABLE IF NOT EXISTS audit_batches (
            id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            start_seq           BIGINT NOT NULL,
            end_seq             BIGINT NOT NULL,
            merkle_root         BYTEA NOT NULL,
            signature           BYTEA NOT NULL,
            signing_key_version INT NOT NULL,
            sealed_at           TIMESTAMPTZ NOT NULL DEFAULT now()
          )
          SQL
        <<-SQL,
          CREATE TABLE IF NOT EXISTS kek_versions (
            version     INT PRIMARY KEY,
            source      TEXT NOT NULL,
            source_ref  TEXT,
            created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
            retired_at  TIMESTAMPTZ
          )
          SQL
        <<-SQL,
          CREATE OR REPLACE FUNCTION audit_no_modify() RETURNS trigger LANGUAGE plpgsql AS $$
          BEGIN RAISE EXCEPTION 'audit_events is append-only'; END $$
          SQL
        "DROP TRIGGER IF EXISTS audit_events_no_update ON audit_events",
        <<-SQL,
          CREATE TRIGGER audit_events_no_update
            BEFORE UPDATE OR DELETE OR TRUNCATE
            ON audit_events
            EXECUTE FUNCTION audit_no_modify()
          SQL
      ]),
      Step.new(2, [
        "ALTER TABLE credentials ADD COLUMN IF NOT EXISTS last_rotated_at TIMESTAMPTZ",
        "UPDATE credentials SET last_rotated_at = updated_at WHERE last_rotated_at IS NULL",
      ]),
      Step.new(3, [
        "CREATE INDEX IF NOT EXISTS credentials_last_rotated_at ON credentials(last_rotated_at)",
        "CREATE INDEX IF NOT EXISTS credential_versions_credential_id ON credential_versions(credential_id)",
        <<-SQL,
          CREATE UNIQUE INDEX IF NOT EXISTS rotations_one_in_flight_per_cred
            ON rotations(credential_id)
            WHERE state NOT IN ('completed','failed','aborted','inconsistent')
          SQL
      ]),
      Step.new(4, [
        "DROP INDEX IF EXISTS rotations_in_flight",
        "DROP INDEX IF EXISTS rotations_one_in_flight_per_cred",
        <<-SQL,
          CREATE INDEX rotations_in_flight
            ON rotations(state)
            WHERE state NOT IN ('Completed','Failed','Aborted','Inconsistent')
          SQL
        <<-SQL,
          CREATE UNIQUE INDEX rotations_one_in_flight_per_cred
            ON rotations(credential_id)
            WHERE state NOT IN ('Completed','Failed','Aborted','Inconsistent')
          SQL
      ]),
      Step.new(5, [
        <<-'SQL',
          CREATE FUNCTION audit_record_text(record jsonb) RETURNS text LANGUAGE sql AS $$
            SELECT replace(
              '{"event_type":' || (record->'event_type')::text
              || ',"actor":' || (record->'actor')::text
              || ',"target_id":' || (record->'target_id')::text
              || ',"payload":{' || COALESCE((
                   SELECT string_agg(to_json(key)::text || ':' || value::text, ',' ORDER BY array_position(ARRAY[
                     'rotation_id', 'step', 'error', 'policy_name', 'reason', 'expected_hash', 'actual_hash',
                     'severity', 'message', 'start_seq', 'end_seq', 'signing_key_version'], key))
                   FROM jsonb_each(record->'payload')), '')
              || '}}',
              chr(127), '\u007f')
          $$
          SQL
        <<-SQL,
          ALTER TABLE audit_events
            ALTER COLUMN payload TYPE json
            USING COALESCE(audit_record_text(payload), payload::text)::json
          SQL
        "DROP FUNCTION audit_record_text(jsonb)",
      ]),
      Step.new(6, [
        <<-SQL,
          CREATE OR REPLACE FUNCTION audit_no_modify() RETURNS trigger LANGUAGE plpgsql AS $$
          BEGIN RAISE EXCEPTION '% is append-only', TG_TABLE_NAME; END $$
          SQL
        <<-SQL,
          CREATE TRIGGER audit_batches_no_update
            BEFORE UPDATE OR DELETE OR TRUNCATE
            ON audit_batches
            EXECUTE FUNCTION audit_no_modify()
          SQL
        "CREATE INDEX audit_events_target_id ON audit_events(target_id, seq)",
      ]),
    ]

    INSUFFICIENT_PRIVILEGE = "42501"

    def self.run(db : DB::Database) : Nil
      applied = applied_versions(db)
      pending = MIGRATIONS.reject { |step| applied.includes?(step.version) }
      return if pending.empty?

      db.exec("CREATE TABLE IF NOT EXISTS schema_migrations (version INT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())")
      pending.each { |step| apply(db, step) }
    rescue ex : PQ::PQError
      raise ex unless ex.field_message(:code) == INSUFFICIENT_PRIVILEGE
      if applied.nil?
        raise SchemaError.new("this role has no rights in the database (#{ex.message}); run config/postgres-grants.sql as the owner role first", cause: ex)
      end
      raise SchemaError.new("the database schema is out of date and this role may not change it (#{ex.message}); run 'cre migrate' as the owner role first", cause: ex)
    end

    private def self.apply(db : DB::Database, step : Step) : Nil
      db.transaction do |tx|
        step.statements.each { |statement| tx.connection.exec(statement) }
        tx.connection.exec("INSERT INTO schema_migrations (version) VALUES ($1)", step.version)
      end
    end

    private def self.applied_versions(db : DB::Database) : Set(Int32)
      return Set(Int32).new unless db.query_one("SELECT to_regclass('schema_migrations') IS NOT NULL", as: Bool)
      db.query_all("SELECT version FROM schema_migrations", as: Int32).to_set
    end
  end
end
