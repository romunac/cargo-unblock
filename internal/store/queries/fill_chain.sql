-- Walk up from the vulnerable package. UNION keeps one row per package and
-- distance; the distance limit ends the walk even if a lockfile had a cycle.
WITH RECURSIVE up (id, distance) AS (
  SELECT :package, 0
  UNION
  SELECT parent.id, up.distance + 1
  FROM up
  JOIN dependency d ON d.child_id = up.id
  JOIN package parent ON parent.id = d.parent_id AND parent.from_crates_io = 1
  WHERE up.distance < (SELECT COUNT(*) FROM package)
)
INSERT INTO chain (package_id, shortest, longest)
SELECT id, MIN(distance), MAX(distance) FROM up GROUP BY id;
