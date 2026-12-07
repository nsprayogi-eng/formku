ALTER TABLE submissions ADD COLUMN wa_number TEXT DEFAULT '';
CREATE UNIQUE INDEX IF NOT EXISTS idx_unique_form_wa ON submissions(form_id, wa_number) WHERE wa_number != '';
