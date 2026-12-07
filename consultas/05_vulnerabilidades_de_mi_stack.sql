-- 05_vulnerabilidades_de_mi_stack.sql
-- Pregunta: ¿Qué vulnerabilidades afectan a mi stack (Django, Angular, Node.js, SQL Server)?
-- Conceptos: IN, JOIN, GROUP BY
-- Tablas: productos_afectados (proveedor, producto) y tu vista mejor_cvss (consulta 04)
-- Pistas:
--   - Primero explora cómo se llaman en los CPE: busca con LIKE '%django%' qué proveedor/producto usan.
--   - Muestra por producto: cuántas CVE tiene y cuántas son críticas.
--   - Ojo: vulnerable = false marca la PLATAFORMA, no el software afectado ("la app X es vulnerable
--     cuando corre sobre Windows"). En estos datos, 3,122 CVE mencionan Windows solo como plataforma.
--     Para este stack no cambia el resultado, pero hay que filtrarlo siempre.
--   - Ojo 2: LIKE '%django%' trae falsos positivos: un framework de Go (gofiber:django), plugins de
--     terceros (django-cms, django-wiki...). Por eso al final se filtra por proveedor Y producto exactos.

SELECT pa.proveedor, pa.producto,
    count(DISTINCT pa.cve_id) AS total_cve,
    count(DISTINCT pa.cve_id) FILTER (WHERE m.severidad = 'CRITICAL') AS criticas
FROM productos_afectados pa
JOIN mejor_cvss m ON pa.cve_id = m.cve_id
WHERE pa.vulnerable
  AND (   (pa.proveedor = 'djangoproject' AND pa.producto = 'django')
       OR (pa.proveedor = 'angular'       AND pa.producto = 'angular')
       OR (pa.proveedor = 'nodejs'        AND pa.producto = 'node.js')
       OR (pa.proveedor = 'microsoft'     AND pa.producto LIKE 'sql_server_20%'))
GROUP BY pa.proveedor, pa.producto
ORDER BY total_cve DESC;
