-- Every crate whose releases matter: the vulnerable ones and all that lead to them.
WITH RECURSIVE up (id) AS (
  SELECT p.id
  FROM package p
  JOIN affected_range r
    ON r.crate = p.name
   AND p.sort_key >= r.from_key
   AND (r.fixed_key IS NULL OR p.sort_key < r.fixed_key)
  WHERE p.from_crates_io = 1
  UNION
  SELECT parent.id
  FROM up
  JOIN dependency d ON d.child_id = up.id
  JOIN package parent ON parent.id = d.parent_id AND parent.from_crates_io = 1
)
SELECT DISTINCT p.name FROM up JOIN package p ON p.id = up.id ORDER BY p.name;
