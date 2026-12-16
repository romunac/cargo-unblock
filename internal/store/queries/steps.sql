-- Every release the chosen candidate brings with it on the chain, top first,
-- with the locked version each one replaces (empty when it is already locked).
WITH RECURSIVE tree (id, depth) AS (
  SELECT :candidate, 0
  UNION
  SELECT pick.candidate_id, tree.depth + 1
  FROM tree
  JOIN candidate c ON c.id = tree.id
  JOIN release_dependency d ON d.release_id = c.release_id
  JOIN pick ON pick.package_id = c.package_id AND pick.crate = d.crate AND pick.req = d.req
)
SELECT c.crate, c.version, COALESCE(r.rust_version, ''), COALESCE(r.rust_number, 0),
       CASE WHEN EXISTS (SELECT 1 FROM package p WHERE p.name = c.crate AND p.version = c.version) THEN ''
            ELSE COALESCE((
              SELECT p.version
              FROM chain JOIN package p ON p.id = chain.package_id
              WHERE p.name = c.crate
              ORDER BY p.sort_key <= c.sort_key DESC, p.sort_key DESC
              LIMIT 1
            ), '') END
FROM (SELECT id, MIN(depth) AS depth FROM tree GROUP BY id) t
JOIN candidate c ON c.id = t.id
JOIN release r ON r.id = c.release_id
ORDER BY t.depth, c.crate, c.sort_key;
