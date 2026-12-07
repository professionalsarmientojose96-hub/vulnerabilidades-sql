--==================================================================================
--= 01_carga_nvd.sql — Carga UN archivo anual de NVD (se ejecuta una vez por año)  =
--==================================================================================
--= NVD viene como JSON anidado: un objeto con una lista "vulnerabilities",        =
--= y cada CVE trae listas dentro de listas (métricas, configuraciones...).        =
--= La técnica para aplanarlo es unnest(): convierte cada elemento de una          =
--= lista en una fila.                                                             =
--==================================================================================

-- ---------------------------------------------------------------------
-- 1. Tabla de paso: una fila por CVE, con el JSON completo de cada una
-- ---------------------------------------------------------------------
CREATE OR REPLACE TEMP TABLE nvd_crudo AS
SELECT unnest(vulnerabilities).cve AS cve
FROM read_json(
    '{archivo_nvd}',                       -- construir_base.py pone aquí cada archivo anual
    maximum_object_size := 2000000000      -- cada archivo es un solo objeto JSON grande
);

-- ---------------------------------------------------------------------
-- 2. cve: datos generales
-- ---------------------------------------------------------------------
INSERT OR IGNORE INTO cve
SELECT DISTINCT ON (cve.id)
    cve.id,
    cve.published::TIMESTAMP,
    cve.lastModified::TIMESTAMP,
    cve.vulnStatus,
    list_filter(cve.descriptions, lambda d: d.lang = 'en')[1].value
FROM nvd_crudo
ORDER BY cve.id, cve.lastModified DESC;

-- ---------------------------------------------------------------------
-- 3. cvss: puntajes de todas las versiones y fuentes
-- ---------------------------------------------------------------------
-- En CVSS 2.0 la severidad está fuera de cvssData; en las demás, dentro.

INSERT INTO cvss
SELECT cve_id, m.cvssData.version, m.source, m.type,
       m.cvssData.baseScore, m.cvssData.baseSeverity, m.cvssData.vectorString
FROM (SELECT cve.id AS cve_id, unnest(cve.metrics.cvssMetricV40) AS m FROM nvd_crudo)
UNION ALL
SELECT cve_id, m.cvssData.version, m.source, m.type,
       m.cvssData.baseScore, m.cvssData.baseSeverity, m.cvssData.vectorString
FROM (SELECT cve.id AS cve_id, unnest(cve.metrics.cvssMetricV31) AS m FROM nvd_crudo)
UNION ALL
SELECT cve_id, m.cvssData.version, m.source, m.type,
       m.cvssData.baseScore, m.cvssData.baseSeverity, m.cvssData.vectorString
FROM (SELECT cve.id AS cve_id, unnest(cve.metrics.cvssMetricV30) AS m FROM nvd_crudo)
UNION ALL
SELECT cve_id, m.cvssData.version, m.source, m.type,
       m.cvssData.baseScore, m.baseSeverity, m.cvssData.vectorString
FROM (SELECT cve.id AS cve_id, unnest(cve.metrics.cvssMetricV2) AS m FROM nvd_crudo);

-- ---------------------------------------------------------------------
-- 4. debilidades: lista dentro de lista (weaknesses -> description)
-- ---------------------------------------------------------------------

INSERT INTO debilidades
SELECT DISTINCT cve_id, d.value
FROM (
    SELECT cve_id, unnest(w.description) AS d
    FROM (SELECT cve.id AS cve_id, unnest(cve.weaknesses) AS w FROM nvd_crudo)
)
WHERE d.lang = 'en' AND d.value LIKE 'CWE-%';

-- ---------------------------------------------------------------------
-- 5. productos_afectados: tres niveles (configurations -> nodes -> cpeMatch)
-- ---------------------------------------------------------------------
-- El CPE tiene la forma cpe:2.3:tipo:proveedor:producto:version:...
-- por eso el proveedor es la posición 4 y el producto la 5.

INSERT INTO productos_afectados
SELECT DISTINCT
    cve_id,
    m.criteria,
    string_split(m.criteria, ':')[4],
    string_split(m.criteria, ':')[5],
    m.vulnerable,
    m.versionStartIncluding,
    m.versionStartExcluding,
    m.versionEndIncluding,
    m.versionEndExcluding
FROM (
    SELECT cve_id, unnest(n.cpeMatch) AS m
    FROM (
        SELECT cve_id, unnest(c.nodes) AS n
        FROM (SELECT cve.id AS cve_id, unnest(cve.configurations) AS c FROM nvd_crudo)
    )
);

DROP TABLE nvd_crudo;
