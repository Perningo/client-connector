ALTER TABLE rate_counters ADD COLUMN prev_window INTEGER NOT NULL DEFAULT 0;
ALTER TABLE rate_counters ADD COLUMN prev_count INTEGER NOT NULL DEFAULT 0;

CREATE TRIGGER audit_no_update
BEFORE UPDATE ON audit_log
BEGIN
  SELECT RAISE(ABORT, 'append only');
END;

CREATE TRIGGER audit_no_delete
BEFORE DELETE ON audit_log
BEGIN
  SELECT RAISE(ABORT, 'append only');
END;
