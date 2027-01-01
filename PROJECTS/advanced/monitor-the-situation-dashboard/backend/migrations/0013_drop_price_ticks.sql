-- ©AngelaMos | 2026
-- 0013_drop_price_ticks.sql

-- The dashboard needs one price per minute, and btc_eth_minute has it. Every
-- single tick would be ten rows a second that nothing reads.

-- +goose Up
-- +goose StatementBegin
DROP TABLE btc_eth_ticks;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
CREATE TABLE btc_eth_ticks (
    symbol      text NOT NULL,
    ts          timestamptz NOT NULL,
    price       numeric(18,8) NOT NULL,
    volume_24h  numeric(20,8),
    PRIMARY KEY (symbol, ts)
);
CREATE INDEX idx_ticks_time_brin ON btc_eth_ticks USING BRIN (ts);
-- +goose StatementEnd
