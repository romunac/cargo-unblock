-- One row per direct dependency that leads to the vulnerable package, with the
-- best release to move it to. Candidate columns are NULL when there is none.
WITH direct AS (
  SELECT p.id, p.name, p.version, GROUP_CONCAT(DISTINCT owner.name) AS required_by
  FROM chain
  JOIN package p ON p.id = chain.package_id
  JOIN dependency d ON d.child_id = p.id
  JOIN package owner ON owner.id = d.parent_id AND owner.from_crates_io = 0
  GROUP BY p.id
),
option AS (
  SELECT direct.id AS direct_id, c.id AS candidate_id, c.needs_rust,
         c.needs_rust <= :rust AS fits,
         req_matches('^' || direct.version, c.version) AS compatible,
         c.undeclared, c.sort_key
  FROM direct
  JOIN candidate c ON c.package_id = direct.id AND c.older = 0
),
ranked AS (
  SELECT *, ROW_NUMBER() OVER (
    PARTITION BY direct_id
    ORDER BY fits DESC,
             CASE WHEN NOT fits THEN needs_rust END,
             compatible DESC,
             undeclared,
             sort_key
  ) AS position
  FROM option
)
SELECT direct.id, direct.required_by, ranked.candidate_id, ranked.needs_rust,
       CASE WHEN ranked.candidate_id IS NULL THEN 'NO FIX'
            WHEN NOT ranked.fits THEN 'BLOCKED'
            WHEN ranked.compatible THEN 'UPDATE'
            ELSE 'EDIT' END,
       COALESCE(NOT ranked.compatible, 0)
FROM direct
LEFT JOIN ranked ON ranked.direct_id = direct.id AND ranked.position = 1
ORDER BY direct.name, direct.version;
