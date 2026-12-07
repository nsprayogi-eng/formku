CREATE TABLE IF NOT EXISTS mylist_rows (
  id TEXT PRIMARY KEY,
  form_id TEXT NOT NULL,
  values_json TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1,
  updated_by TEXT DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY (form_id) REFERENCES forms(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_mylist_rows_form_id ON mylist_rows(form_id);
