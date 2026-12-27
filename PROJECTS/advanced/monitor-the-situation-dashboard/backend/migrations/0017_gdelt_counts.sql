-- ©AngelaMos | 2026
-- 0017_gdelt_counts.sql

-- The number of articles in the files of GDELT, and of those about each theme.
-- The last day is the baseline for the next file. To count it again after every
-- restart would take a download of 300 MB. A file that is missing or broken has
-- a row without articles, so that it is not asked for again.

-- +goose Up
-- +goose StatementBegin
CREATE TABLE gdelt_counts (
    file_time   timestamptz PRIMARY KEY,
    articles    integer NOT NULL,
    themes      jsonb NOT NULL
);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS gdelt_counts;
-- +goose StatementEnd
