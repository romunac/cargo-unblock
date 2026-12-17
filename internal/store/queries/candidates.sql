-- A release is a candidate when no target advisory affects it and every
-- requirement it places on a processed chain crate has a pick. It must not add an
-- advisory that the locked versions of the crate do not have. Releases already
-- in the lockfile are trusted to build on the pinned compiler.
INSERT INTO candidate (package_id, release_id, crate, version, sort_key, older, needs_rust, undeclared)
WITH done_crate AS (
  SELECT DISTINCT p.name FROM chain c JOIN package p ON p.id = c.package_id WHERE c.done = 1
),
usable AS (
  SELECT r.*, EXISTS (SELECT 1 FROM package p WHERE p.name = r.crate AND p.version = r.version) AS locked
  FROM release r
  WHERE r.crate = :crate
    -- Nothing moves backwards unless asked. Older lines count if one is locked too,
    -- but never a release below a locked one of its own compatible line.
    AND (:allow_older OR (
      r.sort_key >= (SELECT MIN(p.sort_key) FROM package p WHERE p.name = r.crate)
      AND NOT EXISTS (
        SELECT 1 FROM package p
        WHERE p.name = r.crate AND p.from_crates_io = 1 AND p.sort_key > r.sort_key
          AND req_matches('^' || r.version, p.version)
      )
    ))
    AND NOT EXISTS (
      SELECT 1
      FROM affected_range a
      WHERE a.crate = r.crate
        AND r.sort_key >= a.from_key
        AND (a.fixed_key IS NULL OR r.sort_key < a.fixed_key)
        AND (
          a.advisory_id IN (SELECT advisory_id FROM target)
          OR NOT EXISTS (
            SELECT 1
            FROM affected_range known
            JOIN package p ON p.name = known.crate
            WHERE known.advisory_id = a.advisory_id
              AND known.crate = a.crate
              AND p.sort_key >= known.from_key
              AND (known.fixed_key IS NULL OR p.sort_key < known.fixed_key)
          )
        )
    )
)
SELECT :package, u.id, u.crate, u.version, u.sort_key,
       u.sort_key < (SELECT sort_key FROM package WHERE id = :package),
       MAX(CASE WHEN u.locked THEN 0 ELSE COALESCE(u.rust_number, 0) END, COALESCE(MAX(c.needs_rust), 0)),
       MAX(u.rust_number IS NULL AND NOT u.locked, COALESCE(MAX(c.undeclared), 0))
FROM usable u
LEFT JOIN active_dependency d ON d.package_id = :package AND d.release_id = u.id AND d.crate IN (SELECT name FROM done_crate)
  -- A requirement that a safe locked version already meets, and no version on
  -- the chain does, stays where it is: rand ^0.9 keeps rand 0.9.4 even when
  -- rand 0.10.2 leads to the vulnerable crate. Safe means that neither the
  -- version nor anything below it has a target advisory.
  AND NOT (
    EXISTS (
      SELECT 1 FROM package p
      WHERE p.name = d.crate AND p.from_crates_io = 1 AND req_matches(d.req, p.version)
        AND p.id NOT IN (SELECT package_id FROM unsafe)
    )
    AND NOT EXISTS (
      SELECT 1 FROM chain c JOIN package p ON p.id = c.package_id
      WHERE p.name = d.crate AND req_matches(d.req, p.version)
    )
  )
LEFT JOIN pick ON pick.package_id = :package AND pick.crate = d.crate AND pick.req = d.req
LEFT JOIN candidate c ON c.id = pick.candidate_id
WHERE u.locked OR (u.yanked = 0 AND u.prerelease = 0)
GROUP BY u.id
HAVING COUNT(d.crate) = COUNT(c.id);
