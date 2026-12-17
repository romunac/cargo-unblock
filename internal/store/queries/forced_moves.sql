-- What a release to move to asks for that no locked version meets, off the
-- chain: Cargo has to move those crates too, and nothing here checked them.
-- A crate the lockfile does not have yet is left out, as a new dependency.
SELECT DISTINCT a.crate, a.req
FROM release r
JOIN active_dependency a ON a.release_id = r.id
WHERE r.crate = :crate AND r.version = :version
  AND EXISTS (SELECT 1 FROM package p WHERE p.name = a.crate AND p.from_crates_io = 1)
  AND NOT EXISTS (SELECT 1 FROM package p WHERE p.name = a.crate AND req_matches(a.req, p.version))
ORDER BY a.crate, a.req;
