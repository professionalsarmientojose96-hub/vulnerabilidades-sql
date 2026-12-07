-- 03_kev_con_mayor_epss.sql
-- Pregunta: ¿Qué CVE del catálogo KEV tienen más probabilidad de explotación (EPSS)?
-- Conceptos: JOIN, ORDER BY
-- Tablas: kev, epss
-- Pistas:
--   - Muestra cve_id, proveedor, producto, epss y percentil; las 15 primeras.
--   - Piensa: ¿INNER JOIN o LEFT JOIN? ¿Qué pasa con las KEV que no tienen EPSS?

-- cve_id, proveedor y producto vienen de kev; epss y percentil, de epss.
-- LEFT JOIN conserva las KEV sin puntaje EPSS (quedan al final del orden).
-- Desempate: decenas de KEV comparten el EPSS máximo (0.99999); sin percentil y cve_id en el
-- ORDER BY, cuáles salen en el top 15 cambia entre ejecuciones.

SELECT k.cve_id, k.proveedor, k.producto, e.epss, e.percentil
FROM kev k
LEFT JOIN epss e ON k.cve_id = e.cve_id
ORDER BY e.epss DESC, e.percentil DESC, k.cve_id
LIMIT 15;
