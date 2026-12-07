-- 06_dias_hasta_kev.sql
-- Pregunta: ¿Cuántos días pasan entre que se publica una CVE y CISA la agrega a KEV?
-- Conceptos: resta de fechas (date_diff), AVG, MEDIAN, JOIN
-- Tablas: cve (publicado), kev (fecha_agregado)
-- Pistas:
--   - Ojo: publicado es TIMESTAMP y fecha_agregado es DATE.
--   - Compara el promedio con la mediana: ¿por qué son tan distintos?
--   - ¿Hay casos con días negativos? ¿Qué significarían?

SELECT e.cve_id, e.publicado, k.fecha_agregado,
DATEDIFF('day', CAST(e.publicado AS DATE), k.fecha_agregado) AS dias_de_diferencia_cve_a_kev
FROM cve e JOIN kev k ON e.cve_id = k.cve_id
ORDER BY dias_de_diferencia_cve_a_kev DESC
LIMIT 20; 

SELECT
    count(*) AS total,
    round(avg(DATEDIFF('day', CAST(c.publicado AS DATE), k.fecha_agregado)), 1) AS promedio_dias,
    median(DATEDIFF('day', CAST(c.publicado AS DATE), k.fecha_agregado)) AS mediana_dias,
    min(DATEDIFF('day', CAST(c.publicado AS DATE), k.fecha_agregado)) AS minimo,
    max(DATEDIFF('day', CAST(c.publicado AS DATE), k.fecha_agregado)) AS maximo
FROM cve c JOIN kev k ON c.cve_id = k.cve_id;