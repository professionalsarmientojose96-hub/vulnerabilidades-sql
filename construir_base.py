"""
construir_base.py — Crea datos/vulnerabilidades.duckdb a partir de los archivos descargados.

Ejecuta en orden los archivos de sql/ (00_esquema.sql, 01_carga_nvd.sql, ...).
Siempre reconstruye desde cero, así que se puede correr cuantas veces se quiera.

Uso (desde la carpeta del proyecto):
    .venv\\Scripts\\python descargar_datos.py     # primero, bajar los datos
    .venv\\Scripts\\python construir_base.py      # luego, construir la base

Para consultar la base después:
    duckdb datos\\vulnerabilidades.duckdb
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

import duckdb

CARPETA_PROYECTO = Path(__file__).resolve().parent
CARPETA_SQL = CARPETA_PROYECTO / "sql"
CARPETA_CRUDOS = CARPETA_PROYECTO / "datos" / "crudos"
ARCHIVO_BASE = CARPETA_PROYECTO / "datos" / "vulnerabilidades.duckdb"


def main() -> int:
    archivos_sql = sorted(CARPETA_SQL.glob("*.sql"))
    if not archivos_sql:
        print("No hay archivos en sql/")
        return 1

    archivos_nvd = sorted(CARPETA_CRUDOS.glob("nvdcve-2.0-*.json.gz"))
    if not archivos_nvd:
        print("No hay archivos de NVD en datos/crudos/. Corre primero descargar_datos.py")
        return 1

    ARCHIVO_BASE.parent.mkdir(parents=True, exist_ok=True)
    conexion = duckdb.connect(str(ARCHIVO_BASE))
    # Las rutas dentro del SQL son relativas a la carpeta del proyecto.
    conexion.execute(f"SET file_search_path = '{CARPETA_PROYECTO.as_posix()}'")
    # Cada archivo anual de NVD es un solo objeto JSON enorme (hasta ~600 MB).
    # Estos ajustes reducen el uso de memoria al leerlo.
    conexion.execute("SET preserve_insertion_order = false")
    conexion.execute("SET threads = 2")

    for archivo in archivos_sql:
        sql = archivo.read_text(encoding="utf-8")
        # Un SQL con {archivo_nvd} se ejecuta una vez por cada año descargado,
        # para no cargar todos los años en memoria al mismo tiempo.
        ejecuciones = (
            [(f"{archivo.name} [{a.name}]", sql.replace("{archivo_nvd}", a.relative_to(CARPETA_PROYECTO).as_posix()))
             for a in archivos_nvd]
            if "{archivo_nvd}" in sql
            else [(archivo.name, sql)]
        )
        for nombre, texto in ejecuciones:
            inicio = time.perf_counter()
            print(f"Ejecutando {nombre}...", end=" ", flush=True)
            conexion.execute(texto)
            print(f"{time.perf_counter() - inicio:.1f} s")

    print("\nFilas por tabla:")
    for (tabla,) in conexion.execute(
        "SELECT table_name FROM information_schema.tables "
        "WHERE table_type = 'BASE TABLE' ORDER BY table_name"
    ).fetchall():
        (filas,) = conexion.execute(f'SELECT count(*) FROM "{tabla}"').fetchone()
        print(f"  {tabla:22} {filas:>10,}")

    conexion.close()
    print(f"\nBase lista: {ARCHIVO_BASE}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
