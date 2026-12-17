-- Fill active_dependency for every locked crates.io package, for requirements
-- on chain crates. An optional
-- dependency counts when the locked release declares the same one, under the
-- same name in Cargo.toml, and the package depends on a version that it accepts.
INSERT INTO active_dependency (package_id, release_id, crate, req)
SELECT DISTINCT p.id, d.release_id, d.crate, d.req
FROM package p
JOIN release r ON r.crate = p.name
JOIN release_dependency d ON d.release_id = r.id
WHERE p.from_crates_io = 1
  AND d.crate IN (SELECT name FROM chain_crate)
  AND (
    NOT d.optional
    OR EXISTS (
      SELECT 1
      FROM release locked
      JOIN release_dependency used ON used.release_id = locked.id AND used.key = d.key
      JOIN dependency pd ON pd.parent_id = p.id
      JOIN package child ON child.id = pd.child_id AND child.name = used.crate
      WHERE locked.crate = p.name
        AND locked.version = p.version
        AND req_matches(used.req, child.version)
    )
  );
