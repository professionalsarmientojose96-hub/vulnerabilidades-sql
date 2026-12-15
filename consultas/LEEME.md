# Consultas

Una consulta por pregunta, numerada: `01_nombre.sql`, `02_nombre.sql`...
Cada archivo empieza con un comentario que dice qué pregunta responde.

Para correr una consulta desde la consola de DuckDB (en la carpeta del proyecto):

```
duckdb -readonly datos\vulnerabilidades.duckdb
.read consultas/01_nombre.sql
```

`-readonly` evita bloquear la base: con una consola abierta en modo escritura, `construir_base.py` no puede
reconstruirla.

## Preguntas propuestas (de menor a mayor dificultad)

1. ¿Cuántas CVE hay por año de publicación y por severidad? (`GROUP BY`, `EXTRACT`)
2. ¿Cuáles son los 10 tipos de falla (CWE) más comunes? (`GROUP BY` + `ORDER BY` + `LIMIT`)
3. ¿Qué CVE del catálogo KEV tienen más probabilidad EPSS? (`JOIN`)
4. Para cada CVE, ¿cuál es su "mejor" puntaje CVSS? Preferir el de NVD (`Primary`) y la versión más reciente.
   (window function: `ROW_NUMBER() OVER (PARTITION BY ... ORDER BY ...)`)
5. ¿Qué vulnerabilidades afectan a tu stack (Django, Angular, Node.js, SQL Server)? (`LIKE`, `JOIN`, `FILTER`)
6. ¿Cuántos días pasan entre que se publica una CVE y CISA la agrega a KEV? (resta de fechas, `AVG`, `MEDIAN`)
7. ¿Qué proveedores acumulan más vulnerabilidades explotadas en ransomware? (`WHERE` + `GROUP BY` + `HAVING`)
8. Evolución mensual de CVE críticas, con el acumulado del año. (`SUM() OVER (ORDER BY ...)`, CTE con `WITH`)
9. ¿Qué tipos de falla (CWE) se explotan más de lo que pesan en el total? (CTE, `count(*) FILTER`, razones)
10. Si parchas según CVSS, EPSS o una combinación, ¿cuánto trabajo es y cuántas explotadas cubres? (`UNION ALL`, banderas booleanas)
