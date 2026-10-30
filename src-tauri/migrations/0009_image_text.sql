-- The words in an image clip, read by `crate::ocr` after capture, so a
-- screenshot can be searched for and pasted as text.
--
-- NULL means "not read yet" and is what the OCR worker looks for; '' means
-- "read, no text found", so an image is never read twice. Text and notes keep
-- NULL forever and the worker never selects them (it asks for blob rows only).
ALTER TABLE items ADD COLUMN ocr_text TEXT;

-- FTS5 cannot gain a column in place, so the index is rebuilt with it. It is
-- external-content (`content='items'`), which binds columns by *name*: the
-- column above has to exist before the table that names it, and 'rebuild'
-- repopulates from `items` without touching it.
DROP TRIGGER items_ai;
DROP TRIGGER items_ad;
DROP TRIGGER items_au;
DROP TABLE items_fts;

CREATE VIRTUAL TABLE items_fts USING fts5(
  title,
  content,
  ocr_text,
  content='items',
  content_rowid='rowid',
  tokenize='unicode61'
);

CREATE TRIGGER items_ai AFTER INSERT ON items BEGIN
  INSERT INTO items_fts(rowid, title, content, ocr_text)
  VALUES (new.rowid, new.title, new.content, new.ocr_text);
END;

CREATE TRIGGER items_ad AFTER DELETE ON items BEGIN
  INSERT INTO items_fts(items_fts, rowid, title, content, ocr_text)
  VALUES ('delete', old.rowid, old.title, old.content, old.ocr_text);
END;

CREATE TRIGGER items_au AFTER UPDATE ON items BEGIN
  INSERT INTO items_fts(items_fts, rowid, title, content, ocr_text)
  VALUES ('delete', old.rowid, old.title, old.content, old.ocr_text);
  INSERT INTO items_fts(rowid, title, content, ocr_text)
  VALUES (new.rowid, new.title, new.content, new.ocr_text);
END;

INSERT INTO items_fts(items_fts) VALUES ('rebuild');
