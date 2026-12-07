-- 01_cve_por_anio_y_severidad.sql
-- Pregunta: ¿Cuántas CVE hay por año de publicación y por severidad?
-- Conceptos: GROUP BY, EXTRACT (o year()), JOIN
-- Tablas: cve (publicado), cvss (severidad)
-- Pistas:
--   - Una CVE puede tener varios puntajes en cvss: para empezar usa solo los de tipo 'Primary'.
--   - Ordena por año y luego por severidad.

SELECT year(c.publicado) AS anio, s.severidad, count(DISTINCT c.cve_id) AS total
FROM cve c JOIN cvss s ON c.cve_id = s.cve_id
WHERE s.tipo = 'Primary'
GROUP BY anio, s.severidad
ORDER BY anio DESC , s.severidad;
