-- 09_cwe_mas_explotados.sql
-- Pregunta: ¿Qué tipos de falla (CWE) se explotan más de lo que pesan en el total de CVE?
-- Conceptos: CTE con WITH, LEFT JOIN, count(*) FILTER, CROSS JOIN con una fila de totales, razones
-- Tablas: debilidades (cwe), cve (estado), kev
-- Pistas:
--   - Una CVE puede tener varios CWE y repetirse en debilidades: usa DISTINCT (cve_id, cwe).
--   - Quita las CVE rechazadas ('Rejected') y las etiquetas que no son CWE reales
--     ('NVD-CWE-Other', 'NVD-CWE-noinfo'): cwe LIKE 'CWE-%'.
--   - "veces" = (% de las KEV con ese CWE) / (% de todas las CVE con ese CWE).
--     Mayor que 1: se explota más de lo que su volumen haría esperar.
--   - Con pocas KEV la razón es ruidosa: exige un mínimo (HAVING en_kev >= 10).
--   - Desempate final por cwe para que el orden no cambie entre ejecuciones.
--   - Ojo: la base solo trae CVE de NVD 2024-2026; las KEV de años anteriores no entran aquí.
--   - En SQL Server no hay FILTER: count(CASE WHEN en_kev = 1 THEN 1 END).

WITH base AS (
    SELECT DISTINCT d.cve_id, d.cwe, k.cve_id IS NOT NULL AS en_kev
    FROM debilidades d
    JOIN cve c ON c.cve_id = d.cve_id
    LEFT JOIN kev k ON k.cve_id = d.cve_id
    WHERE c.estado <> 'Rejected'
      AND d.cwe LIKE 'CWE-%'
),
totales AS (
    SELECT count(DISTINCT cve_id)                        AS cves_total,
           count(DISTINCT cve_id) FILTER (WHERE en_kev)  AS kev_total
    FROM base
)
SELECT b.cwe,
       count(*)                                     AS cves,
       count(*) FILTER (WHERE b.en_kev)             AS en_kev,
       round(count(*) / count(*) FILTER (WHERE b.en_kev))                                AS una_de_cada,
       round(100.0 * count(*) / any_value(t.cves_total), 2)                              AS pct_total,
       round(100.0 * count(*) FILTER (WHERE b.en_kev) / any_value(t.kev_total), 2)       AS pct_kev,
       round((count(*) FILTER (WHERE b.en_kev) / any_value(t.kev_total))
             / (count(*) / any_value(t.cves_total)), 1)                                  AS veces
FROM base b
CROSS JOIN totales t
GROUP BY b.cwe
HAVING count(*) FILTER (WHERE b.en_kev) >= 10
ORDER BY veces DESC, b.cwe;
