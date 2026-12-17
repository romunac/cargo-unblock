-- Below a direct dependency with no candidate, the first place where the fix
-- stops travelling up: the deepest package with no candidate that has a chain
-- dependency with one. When no package below has a candidate, as when an
-- unmaintained crate has no replacement anywhere, that is the vulnerable crate.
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
ORDER BY EXISTS (
           SELECT 1
           FROM dependency d
           JOIN chain below ON below.package_id = d.child_id
           JOIN candidate c ON c.package_id = d.child_id AND c.older = 0
           WHERE d.parent_id = p.id
         ) DESC,
         chain.longest, p.name
LIMIT 1;
