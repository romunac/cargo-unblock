-- Every release the chosen candidate brings with it on the chain, top first,
-- with the locked version each one replaces (empty when it is already locked).
-- Grouped by release: a crate locked at two versions has a candidate for each, and
-- both can be the same release. The top release replaces the package the
-- candidate is for, even when another part of the project already locks it.
-- The last column says whether the lockfile already has the release, which
-- means it is known to build on the pinned compiler.
WITH RECURSIVE tree (id, depth) AS (
  SELECT :candidate, 0
  UNION
  SELECT pick.candidate_id, tree.depth + 1
  FROM tree
  JOIN candidate c ON c.id = tree.id
  JOIN active_dependency d ON d.package_id = c.package_id AND d.release_id = c.release_id
  JOIN pick ON pick.package_id = c.package_id AND pick.crate = d.crate AND pick.req = d.req
)
SELECT r.crate, r.version, COALESCE(r.rust_version, ''), COALESCE(r.rust_number, 0),
       CASE WHEN t.depth = 0 THEN (
              SELECT CASE WHEN p.version = r.version THEN '' ELSE p.version END
              FROM candidate c JOIN package p ON p.id = c.package_id
              WHERE c.id = :candidate)
            WHEN EXISTS (SELECT 1 FROM package p WHERE p.name = r.crate AND p.version = r.version) THEN ''
            ELSE COALESCE((
              SELECT p.version
              FROM chain JOIN package p ON p.id = chain.package_id
              WHERE p.name = r.crate
              ORDER BY req_matches('^' || p.version, r.version) OR req_matches('^' || r.version, p.version) DESC,
                       p.sort_key <= r.sort_key DESC, p.sort_key DESC
              LIMIT 1
            ), '') END,
       EXISTS (SELECT 1 FROM package p WHERE p.name = r.crate AND p.version = r.version)
FROM (
  SELECT c.release_id, MIN(tree.depth) AS depth
  FROM tree JOIN candidate c ON c.id = tree.id
  GROUP BY c.release_id
) t
JOIN release r ON r.id = t.release_id
ORDER BY t.depth, r.crate, r.sort_key;
