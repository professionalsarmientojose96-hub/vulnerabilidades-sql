-- =====================================================================
-- 02_carga_kev_epss.sql — Carga los catálogos de CISA KEV y FIRST EPSS
-- =====================================================================

-- ---------------------------------------------------------------------
-- 6. kev: catálogo de CISA (CSV)
-- ---------------------------------------------------------------------
INSERT INTO kev
SELECT DISTINCT ON (cveID)
    cveID, vendorProject, product, vulnerabilityName,
    dateAdded::DATE, shortDescription, requiredAction, dueDate::DATE,
    knownRansomwareCampaignUse, forensicTriage, notes, cwes
FROM read_csv('datos/crudos/kev.csv', header := true, all_varchar := true)
ORDER BY cveID;

-- ---------------------------------------------------------------------
-- 7. epss: puntajes de FIRST (CSV comprimido con una línea de comentario)
-- ---------------------------------------------------------------------
INSERT INTO epss
SELECT cve, epss::DOUBLE, percentile::DOUBLE
FROM read_csv('datos/crudos/epss.csv.gz', skip := 1, header := true, all_varchar := true);
