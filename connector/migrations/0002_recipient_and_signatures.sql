ALTER TABLE mailbox_items ADD COLUMN recipient_id TEXT NOT NULL DEFAULT 'chief';

ALTER TABLE updates ADD COLUMN signature TEXT NOT NULL DEFAULT '';

ALTER TABLE updates ADD COLUMN key_id TEXT NOT NULL DEFAULT '';

CREATE TABLE signing_keys (
  key_id TEXT PRIMARY KEY,
  public_key TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX idx_items_recipient ON mailbox_items (recipient_id, created_at);

CREATE TABLE audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at TEXT NOT NULL,
  client_id TEXT NOT NULL,
  tool TEXT NOT NULL,
  result TEXT NOT NULL
);

CREATE INDEX idx_audit_client ON audit_log (client_id, at);

CREATE TABLE rate_counters (
  bucket TEXT PRIMARY KEY,
  window_start INTEGER NOT NULL,
  count INTEGER NOT NULL
);
