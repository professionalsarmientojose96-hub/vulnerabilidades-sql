-- 04_mejor_cvss_por_cve.sql
-- Pregunta: Para cada CVE, ¿cuál es su "mejor" puntaje CVSS disponible?
-- "Mejor" = el de NVD ('Primary') si existe; si no, el de otra fuente. Y de ellos, la versión más reciente.
-- Conceptos: window function: ROW_NUMBER() OVER (PARTITION BY ... ORDER BY ...), QUALIFY o subconsulta
-- Tablas: cvss
-- Pistas:
--   - Numera los puntajes de cada CVE en el orden de preferencia y quédate con el número 1.
--   - En DuckDB puedes filtrar el resultado de una window function con QUALIFY.
--   - Comprueba: el resultado debe tener una sola fila por cve_id.
--   - Este resultado lo vas a reutilizar: considera guardarlo como vista (CREATE VIEW).

--   - Desempate: si dos fuentes 'Secondary' dan la misma versión, sin un tercer criterio
--     (puntaje DESC) el resultado puede cambiar entre ejecuciones.
-- La vista definitiva vive en sql/03_vistas.sql; aquí van las dos formas de escribirla.

-- Opción A — DuckDB: QUALIFY filtra el resultado de la window function
SELECT cve_id, version, tipo, puntaje, severidad
FROM cvss
QUALIFY ROW_NUMBER() OVER (
    PARTITION BY cve_id                        -- la numeración se reinicia en cada CVE
    ORDER BY tipo, version DESC, puntaje DESC  -- primero el tipo, luego la versión
) = 1
LIMIT 20;

-- Opción B — portable (SQL Server, PostgreSQL, MySQL 8+...): sin QUALIFY, con subconsulta
-- (en SQL Server se cambia LIMIT 20 por SELECT TOP 20)
SELECT cve_id, version, tipo, puntaje, severidad
FROM (
    SELECT cve_id, version, tipo, puntaje, severidad,
        ROW_NUMBER() OVER (
            PARTITION BY cve_id
            ORDER BY tipo, version DESC, puntaje DESC
        ) AS preferencia
    FROM cvss
) AS numerados
WHERE preferencia = 1
LIMIT 20;
