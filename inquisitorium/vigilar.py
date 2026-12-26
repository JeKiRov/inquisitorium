"""Se queda mirando una carpeta y revisa lo que va llegando, por ejemplo Descargas."""
from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import time
from datetime import datetime
from pathlib import Path

from . import motores
from .aislar import Fallo, SinCelda, limpio, revisar
from .modelo import Limites
from .veredicto import juzgar

A_MEDIAS = re.compile(r"\.(part|crdownload|tmp|download|partial|aria2|opdownload|!ut|filepart)$", re.I)
NIVELES, TOPE = 4, 20_000


def descargas() -> Path:
    """La carpeta de descargas de tu escritorio, se llame como se llame."""
    casa = Path.home()
    try:
        texto = (Path(os.environ.get("XDG_CONFIG_HOME") or casa / ".config") / "user-dirs.dirs").read_text(encoding="utf-8")
        if m := re.search(r'^XDG_DOWNLOAD_DIR="(.+)"', texto, re.M):
            carpeta = Path(m[1].replace("$HOME", str(casa)))
            if carpeta.is_dir() and carpeta != casa:
                return carpeta
    except OSError:
        pass
    return next((casa / n for n in ("Descargas", "Downloads", "Baixades") if (casa / n).is_dir()), casa / "Descargas")


def foto(carpeta: Path) -> dict[Path, tuple[int, int]]:
    """Qué hay ahora: ruta -> (tamaño, fecha). Sin ocultos, enlaces ni descargas a medias."""
    hay: dict[Path, tuple[int, int]] = {}
    pila = [(carpeta, 0)]
    while pila and len(hay) < TOPE:
        actual, nivel = pila.pop()
        try:
            with os.scandir(actual) as lista:
                for e in lista:
                    if e.name.startswith(".") or e.is_symlink():
                        continue
                    if e.is_dir():
                        if nivel < NIVELES:
                            pila.append((Path(e.path), nivel + 1))
                    elif e.is_file() and not A_MEDIAS.search(e.name):
                        s = e.stat()
                        if s.st_size:
                            hay[Path(e.path)] = (s.st_size, s.st_mtime_ns)
        except OSError:
            continue
    return hay


def nuevos(vistos: dict, antes: dict, ahora: dict) -> list[Path]:
    """Lo que no se ha mirado y lleva dos vueltas sin crecer: ya ha terminado de bajar."""
    return [r for r, v in ahora.items() if vistos.get(r) != v and antes.get(r) == v]


def avisar(titulo: str, texto: str, urgente: bool) -> None:
    if programa := shutil.which("notify-send"):
        # «--» para que un nombre de archivo que empiece por guion no se lea como una opción.
        subprocess.run([programa, "--app-name=Inquisitorium", "--urgency=" + ("critical" if urgente else "normal"), "--", titulo, texto.replace("<", "‹").replace("&", "y")],
                       capture_output=True, timeout=10, check=False)


def apartar(ruta: Path, suma: str) -> Path:
    """Lo saca de la carpeta y le quita los permisos y la extensión. No lo borra: puede ser una falsa alarma."""
    destino = motores.datos() / "apartados"
    destino.mkdir(parents=True, exist_ok=True, mode=0o700)
    nuevo = destino / f"{datetime.now():%Y%m%d-%H%M%S}-{suma[:8]}.apartado"
    shutil.move(str(ruta), nuevo)
    nuevo.chmod(0o400)
    with open(destino / "lista.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps({"archivo": nuevo.name, "estaba": os.fsencode(ruta).decode("utf-8", "replace"), "sha256": suma, "fecha": datetime.now().isoformat(timespec="seconds")}, ensure_ascii=False) + "\n")
    return nuevo


def como_volver(ruta: Path, nuevo: Path) -> str:
    texto, ruta = f"Apartado en {nuevo}", ruta.absolute()
    # Un nombre con órdenes para el terminal no se escribe: está en la lista.
    if limpio(ruta, 4000) == str(ruta):
        return texto + f"\nSi resulta que era una falsa alarma: mv -n {shlex.quote(str(nuevo))} {shlex.quote(str(ruta))} && chmod u+w {shlex.quote(str(ruta))}"
    return texto + f"\nSu nombre y su sitio están apuntados en {nuevo.parent / 'lista.jsonl'}"


def vigilar(carpeta: Path, aparta: bool = False, celda: bool = True, cada: float = 2.0, di=print, ensena=lambda r: None, vueltas: int | None = None) -> None:
    vistos = foto(carpeta)
    antes = dict(vistos)
    di(f"Vigilando {carpeta}. Reviso lo que llegue a partir de ahora. Para salir, Ctrl+C.")
    while vueltas is None or vueltas > 0:
        time.sleep(cada)
        vueltas = None if vueltas is None else vueltas - 1
        ahora = foto(carpeta)
        for ruta in nuevos(vistos, antes, ahora):
            nombre, hora = limpio(ruta.name, 120), f"{datetime.now():%H:%M}"
            vistos[ruta] = ahora[ruta]
            try:
                r = juzgar(revisar([ruta], [], Limites(segundos=600), celda))
            except (Fallo, OSError) as exc:
                di(f"{hora}  sin mirar  {nombre}: {limpio(exc)}")
                continue
            di(f"{hora}  {r['color']:<9}  {nombre}")
            if r["color"] == "verde":
                continue
            ensena(r)
            avisar(f"{nombre}: {r['color']}", r["titulo"], r["color"] == "rojo")
            if aparta and r["color"] == "rojo" and r["piezas"]:
                try:
                    di(como_volver(ruta, apartar(ruta, r["piezas"][0].sha256)))
                except OSError as exc:
                    di(f"No he podido apartarlo: {exc}")
        vistos = {r: v for r, v in vistos.items() if r in ahora}
        antes = ahora


__all__ = ["SinCelda", "apartar", "avisar", "descargas", "foto", "nuevos", "vigilar"]
