-- The locked crates.io release that declares the newest Rust above the pinned
-- one, among the crates whose releases were loaded.
SELECT p.name, p.version, r.rust_version
FROM package p
JOIN release r ON r.crate = p.name AND r.version = p.version
WHERE p.from_crates_io = 1 AND r.rust_number > :rust
ORDER BY r.rust_number DESC, p.name, p.sort_key
LIMIT 1;
