-- ©AngelaMos | 2026
-- 004_entry_point_text.sql
-- BIGINT is signed, so an address in the upper half of the 64-bit range is
-- negative in it. to_hex() reads the same 64 bits as unsigned.

ALTER TABLE analyses
    ALTER COLUMN entry_point TYPE TEXT USING '0x' || to_hex(entry_point);
