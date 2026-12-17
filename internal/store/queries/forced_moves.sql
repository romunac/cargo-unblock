-- What a release to move to asks for that no locked version meets, off the
-- chain: Cargo has to move those crates too, or add them when the lockfile has
-- none yet. An optional requirement counts as in active_dependencies.sql. On a
-- crate that is not locked, it counts when the default features turn it on.
SELECT DISTINCT d.crate, d.req,
       NOT EXISTS (SELECT 1 FROM package p WHERE p.name = d.crate AND p.from_crates_io = 1)
FROM release r
JOIN release_dependency d ON d.release_id = r.id
WHERE r.crate = :crate AND r.version = :version
  AND NOT EXISTS (SELECT 1 FROM package p WHERE p.name = d.crate AND req_matches(d.req, p.version))
  AND (
    NOT d.optional
    OR (d.by_default AND NOT EXISTS (SELECT 1 FROM package p WHERE p.name = d.crate AND p.from_crates_io = 1))
    OR EXISTS (
      SELECT 1
      FROM package p
      JOIN release locked ON locked.crate = p.name AND locked.version = p.version
      JOIN release_dependency used ON used.release_id = locked.id AND used.key = d.key
      JOIN dependency pd ON pd.parent_id = p.id
      JOIN package child ON child.id = pd.child_id AND child.name = used.crate
      WHERE p.name = r.crate AND p.from_crates_io = 1
        AND req_matches(used.req, child.version)
    )
  )
ORDER BY d.crate, d.req;
