-- 02_cwe_mas_comunes.sql
-- Pregunta: ¿Cuáles son los 10 tipos de falla (CWE) más comunes?
-- Conceptos: GROUP BY, ORDER BY, LIMIT
-- Tablas: debilidades
-- Pistas:
--   - Busca qué significan los primeros lugares (CWE-79, CWE-89...): es buen material de entrevista.
--   - Extra: ¿cuántas CVE distintas tiene cada CWE? (count(DISTINCT ...))

SELECT d.cwe as tipo_de_falla , count(DISTINCT d.cve_id) AS fallas_presentes
FROM debilidades d
GROUP BY d.cwe
ORDER BY fallas_presentes DESC
LIMIT 10; 