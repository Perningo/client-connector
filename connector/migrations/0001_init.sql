CREATE TABLE clients (
  id TEXT PRIMARY KEY,
  access TEXT NOT NULL,
  paused INTEGER NOT NULL DEFAULT 0,
  bot_labels TEXT NOT NULL,
  routine_ids TEXT NOT NULL,
  connector_ids TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE tokens (
  client_id TEXT NOT NULL,
  token_sha256 TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL,
  revoked_at TEXT
);

CREATE TABLE updates (
  id TEXT PRIMARY KEY,
  version TEXT NOT NULL,
  summary TEXT NOT NULL,
  body TEXT NOT NULL,
  content_sha256 TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE update_targets (
  update_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  PRIMARY KEY (update_id, client_id)
);

CREATE TABLE update_acks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  update_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  content_sha256 TEXT NOT NULL,
  status TEXT NOT NULL,
  acked_at TEXT NOT NULL
);

CREATE TABLE health_reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  client_id TEXT NOT NULL,
  received_at TEXT NOT NULL,
  report_json TEXT NOT NULL
);

CREATE TABLE call_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at TEXT NOT NULL,
  client_id TEXT NOT NULL,
  tool TEXT NOT NULL,
  update_version TEXT
);

CREATE TABLE mailbox_items (
  id TEXT PRIMARY KEY,
  author_id TEXT NOT NULL,
  type TEXT NOT NULL,
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  content_sha256 TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE mailbox_acks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  item_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  content_sha256 TEXT NOT NULL,
  status TEXT NOT NULL,
  acked_at TEXT NOT NULL
);

CREATE INDEX idx_tokens_hash ON tokens (token_sha256);
CREATE INDEX idx_targets_client ON update_targets (client_id);
CREATE INDEX idx_acks_lookup ON update_acks (client_id, update_id);
CREATE INDEX idx_health_client ON health_reports (client_id, received_at);
CREATE INDEX idx_items_created ON mailbox_items (created_at);
CREATE INDEX idx_item_acks ON mailbox_acks (item_id, client_id);
