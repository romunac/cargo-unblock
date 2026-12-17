-- Every locked package that is affected by a target advisory or depends on one
-- that is, however far down. UNION keeps one row per package, so a cycle ends.
INSERT INTO unsafe (package_id)
WITH RECURSIVE up (id) AS (
  SELECT p.id
  FROM package p
  JOIN affected_range a
    ON a.crate = p.name
   AND a.advisory_id IN (SELECT advisory_id FROM target)
   AND p.sort_key >= a.from_key
   AND (a.fixed_key IS NULL OR p.sort_key < a.fixed_key)
  UNION
  SELECT d.parent_id FROM up JOIN dependency d ON d.child_id = up.id
)
SELECT id FROM up;
