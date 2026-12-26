-- ©AngelaMos | 2026
-- 0006_radar_events.sql

-- AS numbers are unsigned 32-bit, so the upper half does not fit an integer.

-- +goose Up
-- +goose StatementBegin
ALTER TABLE bgp_hijack_events
    ALTER COLUMN hijacker_asn TYPE bigint,
    ALTER COLUMN victim_asns  TYPE bigint[];
ALTER TABLE outage_events
    ALTER COLUMN asns TYPE bigint[];
-- +goose StatementEnd

-- A hijack without a hijacker cannot be shown or alerted on. Radar returns the
-- last day again on the next poll.
-- +goose StatementBegin
DELETE FROM bgp_hijack_events WHERE COALESCE(hijacker_asn, 0) = 0;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
ALTER TABLE outage_events
    ALTER COLUMN asns TYPE integer[];
ALTER TABLE bgp_hijack_events
    ALTER COLUMN victim_asns  TYPE integer[],
    ALTER COLUMN hijacker_asn TYPE integer;
-- +goose StatementEnd
