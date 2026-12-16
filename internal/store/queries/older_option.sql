-- For a fix that does not fit, the closest release of a direct dependency that
-- avoids the vulnerability on the pinned compiler when crates may move back.
-- It stays within the compatible versions, so no breaking change is undone.
SELECT c.id
FROM candidate c
JOIN package p ON p.id = c.package_id
WHERE p.id = :direct
  AND c.needs_rust <= :rust
  AND CASE WHEN c.older THEN req_matches('^' || c.version, p.version)
           ELSE req_matches('^' || p.version, c.version) END
ORDER BY c.undeclared,
         c.older,
         CASE WHEN NOT c.older THEN c.sort_key END,
         c.sort_key DESC
LIMIT 1;
