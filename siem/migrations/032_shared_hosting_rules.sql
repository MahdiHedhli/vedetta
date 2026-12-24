-- Switch off three built-in whitelist rules.
--
-- Shared hosting suffixes don't identify an owner. Cloud and CDN providers give
-- names under them to every customer, so a match says nothing about who is behind a
-- name. The rules had no effect in Core until wildcard patterns were made to match;
-- this keeps it that way. New installs no longer get them.
--
-- Only rows that are still exactly as Vedetta created them change. A rule that an
-- operator added or edited stays as it is, and one that is switched on again after
-- this migration stays on.
UPDATE whitelist_rules
SET enabled = FALSE
WHERE is_default = TRUE
  AND COALESCE(source_ip_pattern, '') = ''
  AND (name, domain_pattern, COALESCE(tag_match, ''), category) IN (VALUES
      ('Amazon AWS',  '*.amazonaws.com',  'beaconing', 'cloud'),
      ('Akamai CDN',  '*.akamaiedge.net', '',          'cloud'),
      ('Google APIs', '*.googleapis.com', 'beaconing', 'cloud'));
