-- A release is a candidate when no target advisory affects it and every
-- requirement it places on a processed chain crate has a pick. Releases already
-- in the lockfile are trusted to build on the pinned compiler.
INSERT INTO candidate (package_id, release_id, crate, version, sort_key, older, needs_rust, undeclared)
WITH done_crate AS (
  SELECT DISTINCT p.name FROM chain c JOIN package p ON p.id = c.package_id WHERE c.done = 1
),
usable AS (
  SELECT r.*, EXISTS (SELECT 1 FROM package p WHERE p.name = r.crate AND p.version = r.version) AS locked
  FROM release r
  WHERE r.crate = :crate
    -- Nothing moves backwards. Older lines count only if one of them is locked too.
    AND r.sort_key >= (SELECT MIN(p.sort_key) FROM package p WHERE p.name = r.crate)
    AND NOT EXISTS (
      SELECT 1
      FROM affected_range a
      JOIN target ON target.advisory_id = a.advisory_id
      WHERE a.crate = r.crate
        AND r.sort_key >= a.from_key
        AND (a.fixed_key IS NULL OR r.sort_key < a.fixed_key)
    )
)
SELECT :package, u.id, u.crate, u.version, u.sort_key,
       u.sort_key < (SELECT sort_key FROM package WHERE id = :package),
       MAX(CASE WHEN u.locked THEN 0 ELSE COALESCE(u.rust_number, 0) END, COALESCE(MAX(c.needs_rust), 0)),
       MAX(u.rust_number IS NULL AND NOT u.locked, COALESCE(MAX(c.undeclared), 0))
FROM usable u
LEFT JOIN release_dependency d ON d.release_id = u.id AND d.crate IN (SELECT name FROM done_crate)
LEFT JOIN pick ON pick.package_id = :package AND pick.crate = d.crate AND pick.req = d.req
LEFT JOIN candidate c ON c.id = pick.candidate_id
WHERE u.locked OR (u.yanked = 0 AND u.prerelease = 0)
GROUP BY u.id
HAVING COUNT(d.crate) = COUNT(c.id);
