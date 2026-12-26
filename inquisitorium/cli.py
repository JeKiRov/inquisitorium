"""El comando `inquisitorium`."""
from __future__ import annotations

import argparse
import os
import shutil
import signal
import sys
import threading
from pathlib import Path

from . import __version__, motores, salida
from .aislar import Fallo, SinCelda, comprobar_celda, revisar
from .modelo import Limites
from .veredicto import codigo, juzgar

AYUDA = """Analiza archivos y carpetas en Linux. Indica qué detectó y qué quedó sin revisar.

  verde     se ha mirado todo y no se ha encontrado nada
  naranja   hay algo sospechoso, o algo que no se ha podido mirar
  rojo      lleva algo malicioso

  inquisitorium factura.zip            mira un archivo
  inquisitorium ~/Descargas            mira una carpeta entera
  inquisitorium actualizar             pone al día las firmas (hazlo cada semana)
  inquisitorium estado                 qué motores hay y si están al día"""


def opciones() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="inquisitorium", description=AYUDA, formatter_class=argparse.RawDescriptionHelpFormatter, add_help=False)
    p.add_argument("rutas", nargs="+", metavar="RUTA", help="archivos o carpetas")
    p.add_argument("-c", "--clave", action="append", default=[], help="contraseña de los comprimidos (se puede repetir)")
    p.add_argument("--consultar", action="store_true", help="pregunta por las huellas en MalwareBazaar y VirusTotal; el archivo no sale de tu equipo")
    p.add_argument("--todo", action="store_true", help="enseña la lista entera y las notas")
    p.add_argument("--json", action="store_true", help="resultado en JSON")
    p.add_argument("--html", metavar="ARCHIVO", type=Path, help="guarda además un informe en una página")
    p.add_argument("--minutos", type=int, default=30, help="tiempo máximo para abrirlo todo (30)")
    p.add_argument("--gigas", type=int, default=4, help="espacio máximo al descomprimir (4)")
    p.add_argument("--temporal", type=Path, help="carpeta donde descomprimir (/var/tmp)")
    p.add_argument("--sin-celda", action="store_true", help="sin aislar; solo si no puedes instalar bubblewrap")
    p.add_argument("--version", action="version", version=f"inquisitorium {__version__}")
    p.add_argument("-h", "--help", action="help", help="esta ayuda")
    p._positionals.title, p._optionals.title = "qué mirar", "opciones"
    return p


def ver_estado() -> int:
    bien = True
    for m in motores.estado():
        bien &= not m.problema
        print(f"  {'✓' if not m.problema else '✗'} {m.nombre:<12}{m.problema or 'firmas del ' + '/'.join(reversed(m.fecha.split('-'))) + (', ' + m.detalle if m.detalle else '')}")
    try:
        comprobar_celda()
        print(f"  ✓ {'Celda':<12}los archivos se abren aislados y sin red")
    except (SinCelda, OSError) as exc:
        bien = False
        print(f"  ✗ {'Celda':<12}{exc}")
    for programa, para, paquete in (("7z", "abre la mayoría de comprimidos", "7zip"), ("zstd", "abre .zst", "zstd"), ("lz4", "abre .lz4", "lz4"), ("lzip", "abre .lz", "lzip"), ("innoextract", "abre instaladores Inno Setup", "innoextract")):
        hay = shutil.which(programa) or programa == "7z" and (shutil.which("7zz") or shutil.which("7za"))
        bien &= bool(hay) or programa != "7z"
        print(f"  {'✓' if hay else '✗' if programa == '7z' else '-'} {programa:<12}{para if hay else f'falta ({para}): sudo apt install {paquete}'}")
    return 0 if bien else 1


def main(argumentos: list[str] | None = None) -> int:
    argumentos = sys.argv[1:] if argumentos is None else argumentos
    if argumentos == ["actualizar"]:
        return 0 if motores.actualizar() else 3
    if argumentos == ["estado"]:
        return ver_estado()
    if not argumentos:
        opciones().print_help()
        return 3
    a = opciones().parse_args(argumentos)
    rutas = [Path(r) for r in a.rutas]
    for r in rutas:
        if not r.exists():
            print(f"No existe: {r}", file=sys.stderr)
            return 3
    # Si lo matan a medias, que borre lo que había descomprimido.
    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(3))
    limites = Limites(total=max(1, a.gigas) * 1024**3, segundos=max(1, a.minutos) * 60)
    viva = sys.stderr.isatty()

    def avance(fase: str, n: int) -> None:
        if viva:
            print(f"\r\x1b[K{ {'abriendo': 'Abriendo', 'mirando': 'Pasando los motores por'}.get(fase, fase) } {n} archivos…", end="", file=sys.stderr, flush=True)

    try:
        r = revisar(rutas, a.clave, limites, not a.sin_celda, avance, a.temporal)
    except SinCelda as exc:
        print(f"{exc}\nSi no puedes, --sin-celda lo mira sin aislar.", file=sys.stderr)
        return 3
    except (Fallo, OSError) as exc:
        print(f"\nNo se ha terminado la revisión, así que no hay veredicto: {exc}", file=sys.stderr)
        return 3
    except KeyboardInterrupt:
        print("\nCancelado: no hay veredicto.", file=sys.stderr)
        return 3
    finally:
        if viva:
            print("\r\x1b[K", end="", file=sys.stderr, flush=True)
    if a.consultar:
        from .consultar import consultar
        r["consulta"] = consultar(r["piezas"], avance)
        if viva:
            print("\r\x1b[K", end="", file=sys.stderr, flush=True)
    r = juzgar(r)
    if a.html:
        try:
            a.html.write_text(salida.en_html(r), encoding="utf-8")
        except OSError as exc:
            print(f"No se ha podido guardar el informe: {exc}", file=sys.stderr)
    try:
        print(salida.en_json(r)) if a.json else salida.terminal(r, todo=a.todo)
        sys.stdout.flush()
    except BrokenPipeError:  # inquisitorium … | head
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    return codigo(r["color"])
