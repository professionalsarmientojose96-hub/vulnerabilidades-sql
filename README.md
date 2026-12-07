# Vulnerabilidades con SQL

Base de datos local de vulnerabilidades (CVE) para practicar **SQL analítico** con datos reales de seguridad.
Junta tres fuentes públicas en **DuckDB** y permite responder preguntas como:

> *¿Qué vulnerabilidades críticas de Django ya se están explotando, ordenadas por probabilidad de ataque?*

Es parte de una suite de seguridad personal, junto con
**[AWELA](https://github.com/professionalsarmientojose96-hub/Advanced_Windows_Event_Log_Analyzer)**
(analizador de logs de Windows) y **[AWELO](https://github.com/professionalsarmientojose96-hub/AWELO)**
(analizador de logs de Linux).

## Fuentes de datos

| Fuente | Qué aporta |
|---|---|
| [NVD](https://nvd.nist.gov/vuln/data-feeds) (NIST) | Todas las vulnerabilidades: descripción, severidad CVSS, tipo de falla (CWE) y productos afectados (CPE) |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Vulnerabilidades que ya se explotan en el mundo real |
| [FIRST EPSS](https://www.first.org/epss/) | Probabilidad diaria de que cada CVE sea explotado en los próximos 30 días |

Por defecto se cargan los CVE de **2024 a 2026** (~190 mil). Se cambia en `ANIOS_NVD` de `descargar_datos.py`.

## Requisitos

- Python 3.11+
- [DuckDB](https://duckdb.org/) 2.0.1 (consola, opcional, para consultar a mano)

## Uso

En Windows (PowerShell):

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt

.venv\Scripts\python descargar_datos.py     # ~100 MB; es incremental
.venv\Scripts\python construir_base.py      # crea datos/vulnerabilidades.duckdb (~1 min)

duckdb -readonly datos\vulnerabilidades.duckdb   # para consultar sin bloquear la base
```

En Linux o macOS es igual, cambiando `.venv\Scripts\python` por `.venv/bin/python`.

`descargar_datos.py` solo vuelve a bajar los archivos de NVD que cambiaron y verifica cada uno contra el
SHA-256 que publica NVD. `construir_base.py` reconstruye la base desde cero cada vez.

## Estructura

```
├── descargar_datos.py        # baja NVD, KEV y EPSS a datos/crudos/
├── construir_base.py         # ejecuta los SQL en orden y crea la base
├── requirements.txt          # duckdb==2.0.1 (misma versión que la consola)
├── sql/
│   ├── 00_esquema.sql        # tablas
│   ├── 01_carga_nvd.sql      # aplana el JSON de NVD (se ejecuta una vez por año)
│   ├── 02_carga_kev_epss.sql # carga los CSV de CISA y FIRST
│   └── 03_vistas.sql         # mejor_cvss: un solo puntaje por CVE (window function)
├── consultas/                # una consulta por pregunta
└── datos/                    # descargas y base generada (no se sube a GitHub)
```

## Modelo de datos

Todas las tablas se relacionan por `cve_id` (por ejemplo `CVE-2025-12345`).

| Tabla | Una fila por |
|---|---|
| `cve` | vulnerabilidad: fechas, estado y descripción |
| `cvss` | puntaje de severidad; una CVE puede tener varios (versiones 2.0 a 4.0 y distintas fuentes) |
| `debilidades` | tipo de falla (CWE) de cada CVE |
| `productos_afectados` | software afectado (CPE), con proveedor, producto y rango de versiones |
| `kev` | CVE explotada según CISA |
| `epss` | probabilidad de explotación según FIRST |
| `mejor_cvss` (vista) | el puntaje preferido de cada CVE: el de NVD si existe, si no el de otra fuente; la versión de CVSS más reciente |

**Nota sobre los datos:** NVD tiene un rezago en el análisis de CVE nuevas, así que muchas no tienen todavía
puntaje CVSS `Primary` (de NVD); en esos casos puede haber uno `Secondary`, del fabricante o de otra fuente.

## Hallazgos

Resultados de las consultas de `consultas/` con datos descargados el 06/12/2026 (CVE de 2024 a 2026).

**1. XSS sigue siendo la falla más reportada, por mucho** (`02_cwe_mas_comunes.sql`).
CWE-79 (Cross-Site Scripting) aparece en 24,472 CVE, más del doble que el segundo lugar, inyección SQL (10,620).
Le siguen falta de autorización (CWE-862) y control de acceso incorrecto (CWE-284): fallas que ningún
framework previene por sí solo, porque dependen de revisar permisos en cada endpoint.
Tres del top 10 son errores de memoria (use-after-free y accesos fuera de límites): ~15,400 CVE que un lenguaje
con seguridad de memoria, como Rust, elimina por diseño.

**2. La mitad de las vulnerabilidades explotadas entra a KEV en menos de una semana** (`06_dias_hasta_kev.sql`).
De 594 CVE de 2024 a 2026 en KEV, la mediana es de **6 días** entre su publicación y la confirmación de explotación,
pero el promedio es de 52.4: unos pocos casos de cientos de días (hasta 904) inflan el promedio.
20 CVE tienen días negativos: CISA las agregó antes de que NVD las publicara (zero-days explotados antes de
su divulgación).

**3. Microsoft y los equipos de perímetro, en la mira del ransomware** (`07_proveedores_ransomware.sql`).
362 de las 1,814 vulnerabilidades de KEV (20%) se han usado en campañas de ransomware. Microsoft encabeza con 117;
6 de los 11 proveedores que le siguen son de equipos de perímetro: VPN y firewalls de Fortinet, SonicWall,
Ivanti, Citrix y Cisco, y almacenamiento en red de QNAP. Los demás son software de servidor (Oracle, VMware,
Apache, Atlassian) y Adobe.

**4. Las más explotables son las más famosas** (`03_kev_con_mayor_epss.sql`).
43 KEV empatan en el EPSS máximo (0.99999); entre ellas aparecen Log4Shell (Log4j), Heartbleed (OpenSSL), Shellshock (Bash),
BlueKeep (RDP) y ProxyShell (Exchange): años después, siguen entre las más probables de ser atacadas.

**5. Las CVE críticas casi se triplicaron** (`08_evolucion_mensual_criticas.sql`).
4,339 críticas en 2024 contra 12,154 en 2026 (al 6 de diciembre). Una parte es real y otra viene de que más
fabricantes califican sus propias CVE: la vista `mejor_cvss` usa esos puntajes cuando NVD todavía no ha
analizado la CVE.

## Aviso

This product uses data from the NVD but is not endorsed or certified by the NVD.
Este proyecto usa datos de la NVD, pero no está respaldado ni certificado por la NVD.

## Licencia

MIT
