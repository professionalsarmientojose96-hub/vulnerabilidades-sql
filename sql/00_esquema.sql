-- ================================================================================
-- 00_esquema.sql — Tablas de la base de vulnerabilidades                         =
-- ================================================================================
-- Una tabla por concepto. Todas se relacionan por cve_id (ej. CVE-2025-12345).   =
--                                                                                =
--   cve                  una fila por vulnerabilidad (datos generales)           =
--   cvss                 puntajes de severidad (una CVE puede tener varios:      =
--                        distintas versiones de CVSS y distintas fuentes)        =
--   debilidades          tipo de falla (CWE) de cada CVE                         =
--   productos_afectados  qué software afecta cada CVE (identificadores CPE)      =
--   kev                  CVE que ya se explotan en el mundo real (CISA)          =
--   epss                 probabilidad de explotación en 30 días (FIRST)          =
-- ================================================================================

CREATE OR REPLACE TABLE cve (
    cve_id        VARCHAR PRIMARY KEY,
    publicado     TIMESTAMP,
    modificado    TIMESTAMP,
    estado        VARCHAR,          -- vulnStatus: Analyzed, Awaiting Analysis, Rejected...
    descripcion   VARCHAR           -- descripción en inglés (NVD no publica otro idioma)
);

CREATE OR REPLACE TABLE cvss (
    cve_id        VARCHAR,
    version       VARCHAR,          -- 4.0, 3.1, 3.0 o 2.0
    fuente        VARCHAR,          -- quién lo calificó (nvd@nist.gov, el fabricante...)
    tipo          VARCHAR,          -- Primary (NVD) o Secondary (otra fuente)
    puntaje       DOUBLE,           -- 0.0 a 10.0
    severidad     VARCHAR,          -- LOW, MEDIUM, HIGH, CRITICAL
    vector        VARCHAR           -- ej. CVSS:3.1/AV:N/AC:L/...
);

CREATE OR REPLACE TABLE debilidades (
    cve_id        VARCHAR,
    cwe           VARCHAR           -- ej. CWE-79 (XSS), CWE-89 (inyección SQL)
);

CREATE OR REPLACE TABLE productos_afectados (
    cve_id                    VARCHAR,
    cpe                       VARCHAR,   -- cpe:2.3:a:djangoproject:django:*:*:...
    proveedor                 VARCHAR,   -- se extrae del CPE (posición 4)
    producto                  VARCHAR,   -- se extrae del CPE (posición 5)
    vulnerable                BOOLEAN,
    version_desde_incluyendo  VARCHAR,
    version_desde_excluyendo  VARCHAR,
    version_hasta_incluyendo  VARCHAR,
    version_hasta_excluyendo  VARCHAR
);

CREATE OR REPLACE TABLE kev (
    cve_id            VARCHAR PRIMARY KEY,
    proveedor         VARCHAR,
    producto          VARCHAR,
    nombre            VARCHAR,
    fecha_agregado    DATE,
    descripcion       VARCHAR,
    accion_requerida  VARCHAR,
    fecha_limite      DATE,
    uso_en_ransomware VARCHAR,      -- Known / Unknown
    triaje_forense    VARCHAR,      -- Yes / No: CISA pide revisión forense
    notas             VARCHAR,
    cwes              VARCHAR
);

CREATE OR REPLACE TABLE epss (
    cve_id      VARCHAR PRIMARY KEY,
    epss        DOUBLE,             -- probabilidad de 0 a 1
    percentil   DOUBLE              -- 0 a 1: qué proporción de CVE tiene un puntaje igual o menor
);
