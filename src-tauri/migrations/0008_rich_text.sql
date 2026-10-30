-- The formatting a copy carried, as the HTML fragment the source app put on the
-- clipboard next to its plain text. Pasting puts it back, so a bold, linked
-- paragraph from a browser arrives bold and linked; Ctrl+T -> Plain text drops
-- it, which is what Ctrl+Shift+V does in the apps Cliptack takes that key from.
--
-- NULL for anything copied without formatting. Never indexed: search runs over
-- the plain text, and the panel never renders this -- it is untrusted markup.
ALTER TABLE items ADD COLUMN html TEXT;
