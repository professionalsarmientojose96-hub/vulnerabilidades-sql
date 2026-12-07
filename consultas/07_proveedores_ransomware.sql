-- 07_proveedores_ransomware.sql
-- Pregunta: ¿Qué proveedores acumulan más vulnerabilidades explotadas en campañas de ransomware?
-- Conceptos: WHERE, GROUP BY, HAVING
-- Tablas: kev (proveedor, uso_en_ransomware)
-- Pistas:
--   - uso_en_ransomware vale 'Known' cuando se sabe que se usó en ransomware.
--   - Muestra solo proveedores con 3 o más (HAVING).

SELECT k.proveedor, count(*) AS cve_ransomware
FROM kev k
WHERE k.uso_en_ransomware = 'Known'
GROUP BY k.proveedor
HAVING count(*) >= 3
ORDER BY cve_ransomware DESC;