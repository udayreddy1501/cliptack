-- Sensitive-clip guard (`crate::sensitive`).
--
-- `sensitive_kind` names what the detector found ('aws_access_key', 'jwt',
-- 'payment_card', ...) and is NULL for every ordinary row, including all rows
-- that existed before this migration -- nothing already stored changes.
--
-- `expires_at` is when `db::retention` will hard-delete the row. Pinning a
-- sensitive clip clears it: keeping a secret is allowed, it just has to be a
-- deliberate act rather than the default.
ALTER TABLE items ADD COLUMN sensitive_kind TEXT;
ALTER TABLE items ADD COLUMN expires_at INTEGER;

-- The expiry pass runs every 30 seconds, so it must be an index probe, not a
-- table scan. Partial: only the handful of rows that can expire are indexed.
CREATE INDEX idx_items_expires ON items(expires_at)
  WHERE expires_at IS NOT NULL;
