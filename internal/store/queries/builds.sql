-- How one release built on the newest compiler TierWatch tried that is not newer
-- than the pinned one. A target counts as passed if any build for it passed.
SELECT rust, SUM(passed), COUNT(*)
FROM (
  SELECT rust, rust_number, MAX(passed) AS passed
  FROM build_check
  WHERE crate = :crate AND version = :version AND rust_number <= :rust
  GROUP BY rust, rust_number, target
)
GROUP BY rust, rust_number
ORDER BY rust_number DESC
LIMIT 1;
