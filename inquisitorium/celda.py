"""Lo que se ejecuta dentro de la celda: sin red, sin tu carpeta personal y sin permisos.

Recibe el encargo en JSON por la entrada y devuelve líneas JSON por la salida.
"""
from __future__ import annotations

import json
import resource
import shutil
import sys
import threading
import time
from pathlib import Path

from . import mirar, motores
from .explorar import Taller
from .modelo import Limites

MUESTRA = 16 << 20


def dice(**cosas) -> None:
    sys.stdout.write(json.dumps(cosas) + "\n")
    sys.stdout.flush()


def trabajar(encargo: dict) -> dict:
    raiz = Path(encargo["taller"])
    limites = Limites(**encargo["limites"])
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    tope = max(limites.archivo, 2 * motores.MB) + 256 * motores.MB
    resource.setrlimit(resource.RLIMIT_FSIZE, (tope, resource.getrlimit(resource.RLIMIT_FSIZE)[1]))
    piezas_dir = raiz / "piezas"
    piezas_dir.mkdir()
    taller = Taller(piezas_dir, limites, encargo["claves"])

    fin = threading.Event()

    def cuenta() -> None:
        while not fin.wait(0.3):
            dice(fase="abriendo", n=len(taller.piezas))

    hilo = threading.Thread(target=cuenta, daemon=True)
    hilo.start()
    try:
        for ruta, nombre in encargo["entradas"]:
            taller.meter(Path(ruta), nombre)
    except Exception as exc:
        taller.parado = taller.parado or f"No se ha podido leer todo ({type(exc).__name__})"
    taller.recorrer()
    fin.set()
    hilo.join()
    piezas = taller.piezas
    unicas = [p for p in piezas if p.repetida is None and p.sha256]
    dice(fase="mirando", n=len(piezas))

    macros: dict[int, list[str]] = {}
    for p in unicas:
        try:
            with open(p.ruta, "rb") as f:
                cabeza = f.read(MUESTRA)
            mirar.mirar(p, cabeza, p.ruta)
            if p.nombre.startswith("macro ") and p.padre is not None:
                macros.setdefault(p.padre, []).append(cabeza.decode("utf-8", "replace"))
        except Exception as exc:
            p.falla(f"Ha fallado al mirarlo ({type(exc).__name__})")
    for padre, codigos in macros.items():
        mirar.macros(piezas[padre], "\n".join(codigos))
    mirar.contexto(piezas)

    problemas: dict[str, str] = {}

    def yara() -> None:
        problemas["YARA"] = motores.pasar_yara(unicas, Path(encargo["yara"]))

    def clamav() -> None:
        problemas["ClamAV"] = motores.pasar_clamav(unicas, Path(encargo["clamav"]), raiz, taller.segundos_quedan() + 300)

    def seguro(nombre, que):
        def corre():
            try:
                que()
            except Exception as exc:
                problemas[nombre] = f"ha fallado ({type(exc).__name__})"
        return corre

    hilos = [threading.Thread(target=seguro(n, f)) for n, f in (("YARA", yara), ("ClamAV", clamav)) if encargo.get(n.lower())]
    for h in hilos:
        h.start()
    for h in hilos:
        h.join()
    for p in piezas:  # lo que se diga de un archivo vale para sus copias
        if p.repetida is not None:
            original = piezas[p.repetida]
            for s in original.senales:
                p.ve(s.nivel, s.texto, s.regla, s.motor)
    return {
        "parado": taller.parado, "problemas": {k: v for k, v in problemas.items() if v},
        "piezas": [{"id": p.id, "nombre": p.nombre, "padre": p.padre, "nivel": p.nivel, "tam": p.tam, "sha256": p.sha256, "tipo": p.tipo,
                    "hijos": p.hijos, "repetida": p.repetida, "clave": p.clave, "fallos": p.fallos,
                    "senales": [[s.nivel, s.texto, s.motor, s.regla] for s in p.senales]} for p in piezas],
    }


def main() -> None:
    encargo = json.loads(sys.stdin.read())
    inicio = time.monotonic()
    try:
        resultado = trabajar(encargo)
        dice(fin=resultado, segundos=round(time.monotonic() - inicio, 1))
    except MemoryError:
        dice(error="se ha quedado sin memoria")
    except OSError as exc:
        dice(error="se ha quedado sin disco" if exc.errno in (27, 28) else f"{type(exc).__name__}: {exc}")
    finally:
        for resto in Path(encargo["taller"]).iterdir():
            shutil.rmtree(resto, ignore_errors=True) if resto.is_dir() else resto.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
