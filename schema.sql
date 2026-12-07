CREATE TABLE IF NOT EXISTS forms (
  id TEXT PRIMARY KEY,
  slug TEXT UNIQUE NOT NULL,
  title TEXT NOT NULL,
  description TEXT DEFAULT '',
  banner_json TEXT DEFAULT '{"mode":"none"}',
  quota_limit INTEGER DEFAULT 0,
  prevent_duplicate_wa INTEGER DEFAULT 0,
  wa_phone TEXT DEFAULT '',
  wa_template TEXT DEFAULT '',
  fields_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS submissions (
  id TEXT PRIMARY KEY,
  form_id TEXT NOT NULL,
  wa_number TEXT DEFAULT '',
  answers_json TEXT NOT NULL,
  submitted_at TEXT NOT NULL,
  FOREIGN KEY (form_id) REFERENCES forms(id) ON DELETE CASCADE
);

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

CREATE INDEX IF NOT EXISTS idx_forms_slug ON forms(slug);
CREATE INDEX IF NOT EXISTS idx_submissions_form_id ON submissions(form_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_unique_form_wa ON submissions(form_id, wa_number) WHERE wa_number != '';
CREATE INDEX IF NOT EXISTS idx_mylist_rows_form_id ON mylist_rows(form_id);
