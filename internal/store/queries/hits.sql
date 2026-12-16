-- Locked crates.io packages inside an advisory's affected range. Per package, the
-- highest fixed version comes first and advisories without a fix come last.
SELECT a.id, a.summary, a.kind, p.id, p.name, p.version, COALESCE(r.fixed, '')
FROM package p
JOIN affected_range r
  ON r.crate = p.name
 AND p.sort_key >= r.from_key
 AND (r.fixed_key IS NULL OR p.sort_key < r.fixed_key)
JOIN advisory a ON a.id = r.advisory_id
WHERE p.from_crates_io = 1
ORDER BY p.name, p.sort_key, r.fixed_key DESC, a.id;
