-- For every requirement that releases of this package place on a chain crate
-- already processed, choose the best candidate that satisfies it: one that fits
-- the pinned compiler, then one with a declared compiler, then the lowest
-- compiler if none fits, then the smallest step from what is locked.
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
)
SELECT :package, crate, req, id FROM ranked WHERE position = 1;
