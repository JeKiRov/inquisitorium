"""Prepara la celda, mete dentro al que abre los archivos y no se fía de lo que devuelve."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import asdict
from importlib.util import find_spec
from pathlib import Path

from . import motores
from .modelo import Limites, Pieza, Senal
from .paquetes import instalar

TOPE_RESPUESTA = 400 << 20
SUCIO = re.compile("[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff\ud800-\udfff]")


class SinCelda(Exception):
    """No hay bubblewrap, o este sistema no lo deja funcionar."""


class Fallo(Exception):
    """La revisión no ha terminado."""


def limpio(texto, largo: int = 400) -> str:
    """Un nombre de archivo puede llevar órdenes para el terminal: aquí se quedan en nada."""
    return SUCIO.sub("�", str(texto))[:largo]


def _montajes() -> list[str]:
    """Lo mínimo del sistema, en solo lectura."""
    orden = []
    for ruta in ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32"):
        if os.path.islink(ruta):
            orden += ["--symlink", os.readlink(ruta), ruta]
        elif os.path.isdir(ruta):
            orden += ["--ro-bind", ruta, ruta]
    for ruta in ("/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d", "/etc/alternatives", "/etc/localtime", "/etc/clamav/certs"):
        if os.path.exists(ruta):
            orden += ["--ro-bind", ruta, ruta]
    suyas = {sys.prefix, sys.base_prefix, sys.exec_prefix, str(Path(__file__).resolve().parent.parent / "inquisitorium")}
    paso = os.path.abspath(sys.executable)
    for _ in range(10):  # con pyenv o uv, Python es una cadena de enlaces: hacen falta todos
        suyas.add(str(Path(paso).parent.parent))
        if not os.path.islink(paso):
            break
        paso = os.path.abspath(os.path.join(os.path.dirname(paso), os.readlink(paso)))
    suyas.add(str(Path(os.path.realpath(sys.executable)).parent.parent))
    for modulo in ("yara_x", "olefile", "pefile", "pikepdf"):
        if (spec := find_spec(modulo)) and spec.origin:
            carpeta = Path(spec.origin).parent
            suyas.add(str(carpeta.parent if carpeta.name == modulo else carpeta))
    for ruta in sorted({os.path.abspath(s) for s in suyas}):
        if not ruta.startswith("/usr") and ruta not in ("/", "/bin") and os.path.isdir(ruta):
            orden += ["--ro-bind", ruta, ruta]
    return orden


def _bwrap(taller: Path, entradas: list[tuple[Path, str]], datos: list[Path]) -> list[str]:
    programa = shutil.which("bwrap")
    if not programa:
        raise SinCelda(f"Falta bubblewrap, que es lo que encierra a los archivos: {instalar('bubblewrap')}")
    orden = [programa, "--unshare-all", "--die-with-parent", "--new-session", "--cap-drop", "ALL", "--clearenv",
             "--setenv", "PATH", "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "--setenv", "LANG", "C.UTF-8", "--setenv", "LC_ALL", "C.UTF-8",
             "--setenv", "TMPDIR", "/taller/tmp", "--setenv", "HOME", "/taller/tmp", "--setenv", "PYTHONDONTWRITEBYTECODE", "1",
             "--hostname", "celda", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", *_montajes(), "--dir", "/entrada", "--bind", str(taller), "/taller"]
    for i, (ruta, _) in enumerate(entradas):
        orden += ["--ro-bind", str(ruta), f"/entrada/{i}"]
    for d in datos:
        orden += ["--ro-bind", str(d), f"/datos/{d.name}"]
    return orden


def comprobar_celda() -> None:
    """Falla con un motivo claro si aquí no se puede crear la celda."""
    with tempfile.TemporaryDirectory(prefix="inquisitorium-") as d:
        r = subprocess.run([*_bwrap(Path(d), [], []), "/usr/bin/true"], capture_output=True, text=True, timeout=20)
    if r.returncode:
        raise SinCelda("bubblewrap está instalado, pero el sistema no le deja crear la celda (" + limpio(r.stderr.strip().splitlines()[-1] if r.stderr.strip() else "sin motivo", 160) + ")")


def revisar(rutas: list[Path], claves: list[str], limites: Limites, celda: bool = True, avance=None, temporal: Path | None = None) -> dict:
    """Devuelve {piezas, parado, problemas, segundos, motores, celda}."""
    entradas = [(r.resolve(strict=True), r.name or str(r.resolve().name)) for r in rutas]
    estado = motores.estado()
    listos = {m.nombre: m.listo for m in estado}
    base, reglas = motores.base_clamav() if listos["ClamAV"] else None, motores.datos() / "reglas.yac"
    if celda:
        comprobar_celda()
    if temporal is None and os.access("/var/tmp", os.W_OK):
        temporal = Path("/var/tmp")  # en muchos Linux /tmp es memoria, y aquí se puede llenar
    with tempfile.TemporaryDirectory(prefix="inquisitorium-", dir=temporal, ignore_cleanup_errors=True) as d:
        taller = Path(d)
        (taller / "tmp").mkdir()
        encargo = {"claves": claves, "limites": asdict(limites)}
        if celda:
            fuera = ([base] if base else []) + ([reglas] if listos["YARA"] else [])
            orden = _bwrap(taller, entradas, fuera)
            encargo |= {"taller": "/taller", "entradas": [[f"/entrada/{i}", n] for i, (_, n) in enumerate(entradas)],
                        "clamav": f"/datos/{base.name}" if base else "", "yara": f"/datos/{reglas.name}" if listos["YARA"] else ""}
            entorno = None
        else:
            orden = []
            encargo |= {"taller": str(taller), "entradas": [[str(r), n] for r, n in entradas], "clamav": str(base or ""), "yara": str(reglas) if listos["YARA"] else ""}
            entorno = {**os.environ, "TMPDIR": str(taller / "tmp")}
        # -I: ni la carpeta actual ni las variables de Python pueden colar código.
        arranque = "import sys; sys.path[:0] = %r; from inquisitorium.celda import main; main()" % _rutas_python()
        respuesta = _lanza([*orden, os.path.abspath(sys.executable), "-I", "-c", arranque], encargo, entorno, limites.segundos + 900, avance)
    return {**_revisa_respuesta(respuesta), "motores": estado, "celda": celda}


def _rutas_python() -> list[str]:
    paquete = str(Path(__file__).resolve().parent.parent)
    return list(dict.fromkeys([paquete, *(p for p in sys.path if p.endswith(("site-packages", "dist-packages")))]))


def _lanza(orden: list[str], encargo: dict, entorno, plazo: float, avance) -> dict:
    import threading

    with subprocess.Popen(orden, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=entorno) as proceso:
        quejas: list[bytes] = []
        aparte = threading.Thread(target=lambda: quejas.append(proceso.stderr.read(1 << 20)), daemon=True)
        aparte.start()
        reloj = threading.Timer(plazo, proceso.kill)
        reloj.start()
        try:
            proceso.stdin.write(json.dumps(encargo).encode())
            proceso.stdin.close()
            leido = 0
            while linea := proceso.stdout.readline(TOPE_RESPUESTA):
                leido += len(linea)
                if leido > TOPE_RESPUESTA:
                    raise Fallo("la celda ha devuelto demasiados datos")
                try:
                    mensaje = json.loads(linea)
                except ValueError:
                    raise Fallo("la celda ha devuelto algo que no se entiende") from None
                if "fin" in mensaje:
                    return {**mensaje["fin"], "segundos": mensaje.get("segundos", 0)}
                if "error" in mensaje:
                    raise Fallo(limpio(mensaje["error"]))
                if avance and "fase" in mensaje:
                    avance(limpio(mensaje["fase"], 20), int(mensaje.get("n", 0)))
        except BrokenPipeError:
            pass
        finally:
            reloj.cancel()
            proceso.kill()
            proceso.wait()
            aparte.join(2)
        motivo = limpio((b"".join(quejas).decode("utf-8", "replace").strip().splitlines() or ["se ha cerrado sin avisar"])[-1])
        raise Fallo(motivo)


def _revisa_respuesta(r: dict) -> dict:
    """Todo lo que viene de la celda se trata como texto ajeno."""
    piezas = []
    try:
        for i, x in enumerate(r["piezas"]):
            padre = x["padre"]
            if padre is not None and not 0 <= int(padre) < i:
                raise ValueError
            suma = x["sha256"] if re.fullmatch(r"[0-9a-f]{64}|", x["sha256"]) else ""
            piezas.append(Pieza(i, Path(), limpio(x["nombre"]), padre, int(x["nivel"]), int(x["tam"]), suma, limpio(x["tipo"], 20),
                                [Senal(max(1, min(3, int(n))), limpio(t), limpio(m, 20), limpio(g, 120)) for n, t, m, g in x["senales"]],
                                [limpio(f) for f in x["fallos"]], int(x["hijos"]), x["repetida"], limpio(x["clave"], 80)))
        return {"piezas": piezas, "parado": limpio(r["parado"]), "problemas": {limpio(k, 20): limpio(v) for k, v in r["problemas"].items()}, "segundos": float(r["segundos"])}
    except (KeyError, TypeError, ValueError):
        raise Fallo("la celda ha devuelto algo que no se entiende") from None
