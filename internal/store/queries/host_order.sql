-- Which hosts to update first. A missing temperature sensor does not make an
-- update riskier; any other health, including an unknown one, does.
WITH incidents AS (
  SELECT host_id, count(*) AS total, sum(critical) AS critical
  FROM host_incident
  GROUP BY host_id
),
packages AS (
  SELECT DISTINCT host_id, verdict, crate, version,
         CASE verdict WHEN 'UPDATE' THEN 1 WHEN 'EDIT' THEN 2 WHEN 'BLOCKED' THEN 3 ELSE 4 END AS rank
  FROM host_finding
),
found AS (
  SELECT host_id,
         min(rank) <= 2 AS installable,
         group_concat(verdict || ' ' || crate || ' ' || version, ', ' ORDER BY rank, crate, version) AS text
  FROM packages
  GROUP BY host_id
),
vulnerabilities AS (
  SELECT host_id, count(DISTINCT advisory_id) AS total
  FROM host_finding
  WHERE kind = 'vulnerability'
  GROUP BY host_id
),
grouped AS (
  SELECT h.id, h.name, h.health,
         CASE
           WHEN NOT h.mapped THEN 'unchecked'
           WHEN f.host_id IS NULL THEN 'clean'
           WHEN NOT f.installable THEN 'stuck'
           WHEN h.health NOT IN ('healthy', 'sensor_missing') OR i.host_id IS NOT NULL THEN 'wait'
           ELSE 'update'
         END AS status,
         ifnull(i.total, 0) AS incidents,
         ifnull(i.critical, 0) AS critical,
         ifnull(f.text, '') AS found,
         ifnull(v.total, 0) AS vulnerabilities
  FROM host h
  LEFT JOIN incidents i ON i.host_id = h.id
  LEFT JOIN found f ON f.host_id = h.id
  LEFT JOIN vulnerabilities v ON v.host_id = h.id
)
SELECT id, name, health, status, incidents, critical, found
FROM grouped
ORDER BY CASE status WHEN 'update' THEN 1 WHEN 'wait' THEN 2 WHEN 'stuck' THEN 3 WHEN 'clean' THEN 4 ELSE 5 END,
         vulnerabilities DESC, name, id;
