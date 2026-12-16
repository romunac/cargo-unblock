-- Below a direct dependency with no candidate, the deepest package that has none
-- either: the first place where the fix stops travelling up.
WITH RECURSIVE down (id) AS (
  SELECT :direct
  UNION
  SELECT d.child_id FROM down JOIN dependency d ON d.parent_id = down.id JOIN chain c ON c.package_id = d.child_id
)
SELECT p.name, p.version
FROM down
JOIN chain ON chain.package_id = down.id
JOIN package p ON p.id = down.id
WHERE NOT EXISTS (SELECT 1 FROM candidate c WHERE c.package_id = p.id AND c.older = 0)
ORDER BY chain.longest, p.name
LIMIT 1;
