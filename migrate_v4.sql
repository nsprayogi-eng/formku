ALTER TABLE submissions ADD COLUMN deleted_at TEXT DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_submissions_deleted ON submissions(form_id, deleted_at);
