-- For every requirement that releases of this package place on a chain crate
-- already processed, choose the best candidate that satisfies it: one that fits
-- the pinned compiler, then one with a declared compiler, then the lowest
-- compiler if none fits, then the smallest step from what is locked. Unless older
-- releases are asked for, a requirement never moves below the locked version it
-- resolves to now, even when it accepts older lines too, as getrandom
-- ">=0.3, <0.5" does in tempfile.
INSERT INTO pick (package_id, crate, req, candidate_id)
WITH wanted AS (
  SELECT DISTINCT d.crate, d.req
  FROM release r
  JOIN release_dependency d ON d.release_id = r.id
  WHERE r.crate = :crate
    AND d.crate IN (SELECT p.name FROM chain c JOIN package p ON p.id = c.package_id WHERE c.done = 1)
),
ranked AS (
  SELECT w.crate, w.req, c.id,
         ROW_NUMBER() OVER (
           PARTITION BY w.crate, w.req
           ORDER BY c.needs_rust > :rust,
                    c.undeclared,
                    CASE WHEN c.needs_rust > :rust THEN c.needs_rust END,
                    c.older,
                    CASE WHEN NOT c.older THEN c.sort_key END,
                    c.sort_key DESC
         ) AS position
  FROM wanted w
  JOIN candidate c ON c.crate = w.crate AND c.current = 1 AND req_matches(w.req, c.version)
  WHERE :allow_older OR NOT EXISTS (
    SELECT 1
    FROM dependency d
    JOIN package resolved ON resolved.id = d.child_id
    WHERE d.parent_id = :package AND resolved.name = w.crate
      AND resolved.sort_key > c.sort_key AND req_matches(w.req, resolved.version)
  )
)
SELECT :package, crate, req, id FROM ranked WHERE position = 1;
