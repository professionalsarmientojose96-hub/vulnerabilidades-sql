-- 08_evolucion_mensual_criticas.sql
-- Pregunta: ¿Cómo evolucionan mes a mes las CVE críticas, con su acumulado del año?
-- Conceptos: CTE (WITH), date_trunc, SUM() OVER (PARTITION BY ... ORDER BY ...)
-- Tablas: cve, y tu consulta 04 para la severidad
-- Pistas:
--   - Primero un CTE que cuente las críticas por mes.
--   - Luego el acumulado que se reinicia cada año: PARTITION BY el año.
--   - Extra: agrega la variación contra el mes anterior con LAG().

WITH criticas_por_mes AS (
    SELECT
        date_trunc('month', c.publicado) AS mes,   -- convierte cualquier fecha al día 1 de su mes
        count(*) AS criticas
    FROM cve c
    JOIN mejor_cvss m ON c.cve_id = m.cve_id
    WHERE m.severidad = 'CRITICAL'                     -- solo las críticas
    GROUP BY mes
)

SELECT
    mes,
    criticas,
    SUM(criticas) OVER (PARTITION BY year(mes) ORDER BY mes) AS acumulado_anio
FROM criticas_por_mes
ORDER BY mes;