-- For every requirement that releases of this package place on a chain crate
-- already processed, choose the best candidate that satisfies it: one that fits
-- the pinned compiler, then one with a declared compiler, then the lowest
-- compiler if none fits, then the smallest step from what is locked.
INSERT INTO pick (package_id, crate, req, candidate_id)
WITH wanted AS (
  SELECT DISTINCT d.crate, d.req
  FROM active_dependency d
  WHERE d.package_id = :package
    AND d.crate IN (SELECT p.name FROM chain c JOIN package p ON p.id = c.package_id WHERE c.done = 1)
    -- A requirement that a safe locked version off the chain already meets, and
    -- no version on it does, stays where it is: rand ^0.9 keeps rand 0.9.4 even
    -- when rand 0.10.2 leads to the vulnerable crate.
    AND NOT (
      EXISTS (
        SELECT 1 FROM package p
        WHERE p.name = d.crate AND p.from_crates_io = 1 AND req_matches(d.req, p.version)
          AND p.id NOT IN (SELECT package_id FROM chain)
          AND NOT EXISTS (
            SELECT 1 FROM affected_range a
            WHERE a.crate = p.name AND a.advisory_id IN (SELECT advisory_id FROM target)
              AND p.sort_key >= a.from_key AND (a.fixed_key IS NULL OR p.sort_key < a.fixed_key)
          )
      )
      AND NOT EXISTS (
        SELECT 1 FROM chain c JOIN package p ON p.id = c.package_id
        WHERE p.name = d.crate AND req_matches(d.req, p.version)
      )
    )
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
