-- =====================================================================
-- 03_vistas.sql — Vistas de apoyo para las consultas
-- =====================================================================

-- ---------------------------------------------------------------------
-- mejor_cvss: un solo puntaje por CVE
-- ---------------------------------------------------------------------
-- Una CVE puede tener varios puntajes (distintas versiones de CVSS y
-- distintas fuentes). Orden de preferencia:
--   1. tipo:    'Primary' (NVD) antes que 'Secondary' (otra fuente)
--   2. version: la más reciente (4.0 > 3.1 > 3.0 > 2.0)
--   3. puntaje: el más alto, para desempatar dos fuentes 'Secondary'
--               con la misma versión (sin esto el resultado varía
--               entre ejecuciones)
-- QUALIFY filtra el resultado de la window function (solo DuckDB;
-- en SQL Server se usa una subconsulta, ver consultas/04).

CREATE OR REPLACE VIEW mejor_cvss AS
SELECT cve_id, version, tipo, puntaje, severidad
FROM cvss
QUALIFY ROW_NUMBER() OVER (
    PARTITION BY cve_id
    ORDER BY tipo, version DESC, puntaje DESC
) = 1;
