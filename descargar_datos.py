"""
descargar_datos.py — Descarga los datos públicos de vulnerabilidades.

Fuentes (todas públicas y gratuitas):
  - NVD (NIST): archivos JSON 2.0 por año, con todas las vulnerabilidades (CVE).
  - CISA KEV:   catálogo de vulnerabilidades que ya se explotan en el mundo real.
  - FIRST EPSS: probabilidad diaria de que cada CVE sea explotado en 30 días.

Uso:
    .venv\\Scripts\\python descargar_datos.py

Es incremental: los archivos de NVD solo se vuelven a bajar si NVD los actualizó
(se compara la fecha de su archivo .meta). Cada archivo de NVD se verifica contra
el SHA-256 publicado antes de aceptarlo.

Solo usa la biblioteca estándar de Python.
"""

from __future__ import annotations

import gzip
import hashlib
import shutil
import sys
import time
import urllib.request
from pathlib import Path

# ---------------------------------------------------------------------
# Configuración
# ---------------------------------------------------------------------
ANIOS_NVD = [2024, 2025, 2026]          # Ampliar aquí para cargar más años

CARPETA_PROYECTO = Path(__file__).resolve().parent
CARPETA_CRUDOS = CARPETA_PROYECTO / "datos" / "crudos"

URL_NVD = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{anio}.{extension}"
URL_KEV = "https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv"
URL_EPSS = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

USER_AGENT = "vulnerabilidades-aprendizaje/0.1 (proyecto personal de aprendizaje)"
PAUSA_ENTRE_DESCARGAS_SEGUNDOS = 6       # Cortesía con los servidores
TIEMPO_MAXIMO_SEGUNDOS = 300


# ---------------------------------------------------------------------
# Utilidades
# ---------------------------------------------------------------------
def abrir(url: str):
    solicitud = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    return urllib.request.urlopen(solicitud, timeout=TIEMPO_MAXIMO_SEGUNDOS)


def descargar_a_archivo(url: str, destino: Path) -> None:
    """Descarga a un archivo temporal y lo renombra al final: nunca deja archivos a medias."""
    temporal = destino.with_suffix(destino.suffix + ".parcial")
    with abrir(url) as respuesta, temporal.open("wb") as archivo:
        shutil.copyfileobj(respuesta, archivo)
    temporal.replace(destino)


def leer_meta(texto: str) -> dict[str, str]:
    """Convierte 'clave:valor' por línea en diccionario (formato de los .meta de NVD)."""
    datos = {}
    for linea in texto.splitlines():
        if ":" in linea:
            clave, valor = linea.split(":", 1)
            datos[clave.strip()] = valor.strip()
    return datos


def sha256_descomprimido(archivo_gz: Path) -> str:
    """NVD publica el SHA-256 del JSON sin comprimir."""
    resumen = hashlib.sha256()
    with gzip.open(archivo_gz, "rb") as f:
        for bloque in iter(lambda: f.read(1024 * 1024), b""):
            resumen.update(bloque)
    return resumen.hexdigest().upper()


# ---------------------------------------------------------------------
# Descargas
# ---------------------------------------------------------------------
def descargar_nvd(anio: int) -> bool:
    """Regresa True si descargó, False si ya estaba al día."""
    archivo_gz = CARPETA_CRUDOS / f"nvdcve-2.0-{anio}.json.gz"
    archivo_meta = CARPETA_CRUDOS / f"nvdcve-2.0-{anio}.meta"

    with abrir(URL_NVD.format(anio=anio, extension="meta")) as respuesta:
        texto_meta = respuesta.read().decode("utf-8")
    meta_remoto = leer_meta(texto_meta)

    if archivo_gz.exists() and archivo_meta.exists():
        meta_local = leer_meta(archivo_meta.read_text(encoding="utf-8"))
        if meta_local.get("lastModifiedDate") == meta_remoto.get("lastModifiedDate"):
            print(f"  NVD {anio}: al día ({meta_remoto['lastModifiedDate']})")
            return False

    tamanio_mb = int(meta_remoto.get("gzSize", 0)) / 1_000_000
    print(f"  NVD {anio}: descargando {tamanio_mb:.0f} MB...")
    time.sleep(PAUSA_ENTRE_DESCARGAS_SEGUNDOS)
    descargar_a_archivo(URL_NVD.format(anio=anio, extension="json.gz"), archivo_gz)

    esperado = meta_remoto.get("sha256", "").upper()
    obtenido = sha256_descomprimido(archivo_gz)
    if esperado and obtenido != esperado:
        archivo_gz.unlink()
        raise RuntimeError(f"NVD {anio}: el SHA-256 no coincide; se descartó el archivo")

    archivo_meta.write_text(texto_meta, encoding="utf-8")
    print(f"  NVD {anio}: listo y verificado (SHA-256 correcto)")
    return True


def main() -> int:
    CARPETA_CRUDOS.mkdir(parents=True, exist_ok=True)
    errores = 0

    print("NVD (vulnerabilidades por año)")
    for anio in ANIOS_NVD:
        try:
            descargar_nvd(anio)
        except Exception as error:  # noqa: BLE001 — se informa y se sigue con el resto
            errores += 1
            print(f"  NVD {anio}: ERROR {error}")
        time.sleep(PAUSA_ENTRE_DESCARGAS_SEGUNDOS)

    print("CISA KEV (vulnerabilidades explotadas)")
    try:
        descargar_a_archivo(URL_KEV, CARPETA_CRUDOS / "kev.csv")
        print("  KEV: listo")
    except Exception as error:  # noqa: BLE001
        errores += 1
        print(f"  KEV: ERROR {error}")
    time.sleep(PAUSA_ENTRE_DESCARGAS_SEGUNDOS)

    print("FIRST EPSS (probabilidad de explotación)")
    try:
        descargar_a_archivo(URL_EPSS, CARPETA_CRUDOS / "epss.csv.gz")
        print("  EPSS: listo")
    except Exception as error:  # noqa: BLE001
        errores += 1
        print(f"  EPSS: ERROR {error}")

    print(f"Fin: {errores} errores")
    return 1 if errores else 0


if __name__ == "__main__":
    sys.exit(main())
