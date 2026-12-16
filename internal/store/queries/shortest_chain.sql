-- The shortest way from a direct dependency down to the vulnerable package.
WITH RECURSIVE down (id, shortest) AS (
  SELECT package_id, shortest FROM chain WHERE package_id = :direct
  UNION ALL
  SELECT next.package_id, next.shortest
  FROM down
  JOIN chain next ON next.package_id = (
    SELECT c.package_id
    FROM dependency d
    JOIN chain c ON c.package_id = d.child_id
    WHERE d.parent_id = down.id AND c.shortest = down.shortest - 1
    ORDER BY c.package_id
    LIMIT 1
  )
)
SELECT p.name, p.version FROM down JOIN package p ON p.id = down.id ORDER BY down.shortest DESC;
