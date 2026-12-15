-- 10_reglas_de_priorizacion.sql
-- Pregunta: Si solo parchas según una regla (CVSS, EPSS o una combinación), ¿cuántas CVE te tocan
--           y cuántas de las que ya se explotan (KEV) alcanzas a cubrir?
-- Conceptos: CTE con WITH, varios LEFT JOIN, banderas booleanas, UNION ALL para "despivotar" reglas,
--            count(*) FILTER, cobertura vs eficiencia
-- Tablas: cve (estado), mejor_cvss (vista), epss, kev
-- Pistas:
--   - Arma una fila por CVE con una columna booleana por criterio (critica, epss_alto, en_kev).
--   - Cada regla es una expresión booleana; con UNION ALL las pones una debajo de otra para
--     agruparlas con un solo GROUP BY.
--   - cobertura  = KEV que la regla sí marca / total de KEV        (¿cuántas explotadas atrapas?)
--     eficiencia = KEV que la regla sí marca / CVE que marca la regla (¿cuánto trabajo es útil?)
--   - Las CVE sin EPSS cuentan como EPSS bajo: coalesce(e.epss, 0).
--   - Ojo: el EPSS es el de la fecha de descarga, no el que tenía la CVE antes de entrar a KEV.
--     Entrar a KEV suele subir el EPSS, así que la cobertura de EPSS sale optimista.
--   - Ojo: la base solo trae CVE de NVD 2024-2026.
--   - En SQL Server no hay FILTER ni BOOLEAN: usa BIT y count(CASE WHEN ... THEN 1 END).

WITH universo AS (
    SELECT c.cve_id,
           coalesce(m.severidad = 'CRITICAL', false)  AS critica,
           coalesce(m.puntaje >= 7, false)            AS alta_o_critica,
           coalesce(e.epss, 0) >= 0.10                AS epss_alto,
           k.cve_id IS NOT NULL                       AS en_kev
    FROM cve c
    LEFT JOIN mejor_cvss m ON m.cve_id = c.cve_id
    LEFT JOIN epss e       ON e.cve_id = c.cve_id
    LEFT JOIN kev k        ON k.cve_id = c.cve_id
    WHERE c.estado <> 'Rejected'
),
reglas AS (
    SELECT 'A CVSS critica'           AS regla, critica                  AS marca, en_kev FROM universo
    UNION ALL
    SELECT 'B CVSS alta o critica',             alta_o_critica,                    en_kev FROM universo
    UNION ALL
    SELECT 'C EPSS >= 10%',                     epss_alto,                         en_kev FROM universo
    UNION ALL
    SELECT 'D critica o EPSS >= 10%',           critica OR epss_alto,              en_kev FROM universo
    UNION ALL
    SELECT 'E critica y EPSS >= 10%',           critica AND epss_alto,             en_kev FROM universo
)
SELECT regla,
       count(*) FILTER (WHERE marca)                    AS cves_a_parchar,
       count(*) FILTER (WHERE marca AND en_kev)         AS kev_cubiertas,
       count(*) FILTER (WHERE en_kev)                   AS kev_total,
       round(100.0 * count(*) FILTER (WHERE marca AND en_kev)
                   / count(*) FILTER (WHERE en_kev), 1) AS pct_cobertura,
       round(100.0 * count(*) FILTER (WHERE marca AND en_kev)
                   / count(*) FILTER (WHERE marca), 2)  AS pct_eficiencia
FROM reglas
GROUP BY regla
ORDER BY regla;
