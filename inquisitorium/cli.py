"""El comando `inquisitorium`."""
from __future__ import annotations

import argparse
import getpass
import os
import shutil
import signal
import sys
import threading
from pathlib import Path

from . import __version__, engano, motores, salida
from .aislar import Fallo, SinCelda, comprobar_celda, limpio, revisar
from .modelo import Limites
from .paquetes import instalar
from .veredicto import codigo, juzgar

AYUDA = """Analiza archivos y carpetas en Linux. Indica qué detectó y qué quedó sin revisar.

  verde     se ha mirado todo y no se ha encontrado nada
  naranja   hay algo sospechoso, o algo que no se ha podido mirar
  rojo      lleva algo malicioso o te quiere engañar

  inquisitorium factura.zip            mira un archivo: comprimidos, documentos, correos, apps…
  inquisitorium ~/Descargas            mira una carpeta entera
  inquisitorium vigilar                se queda mirando lo que descargas y te avisa
  inquisitorium enlace DIRECCIÓN       dice de quién es un enlace, sin abrirlo
  inquisitorium actualizar             pone al día las firmas (hazlo cada semana)
  inquisitorium estado                 qué motores hay y si están al día"""


def opciones() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="inquisitorium", description=AYUDA, formatter_class=argparse.RawDescriptionHelpFormatter, add_help=False)
    p.add_argument("rutas", nargs="+", metavar="RUTA", help="archivos o carpetas")
    p.add_argument("-c", "--clave", action="append", default=[], help="contraseña de los comprimidos (se puede repetir)")
    p.add_argument("--pedir-clave", action="store_true", help="te la pregunta, y así no se queda en el historial")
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
        print(f"  {'✓' if hay else '✗' if programa == '7z' else '-'} {programa:<12}{para if hay else f'falta ({para}): {instalar(paquete)}'}")
    if not motores.abre_rar():
        print(f"  - {'RAR':<12}7-Zip no trae el lector de .rar: {instalar('7zip-rar' if shutil.which('apt') else 'unrar')}")
    return 0 if bien else 1


def ver_enlace(direccion: str) -> int:
    """Un enlace de un SMS o de WhatsApp: de quién es de verdad. No se conecta a ningún sitio."""
    pinta = salida.Pintor(salida.con_color(sys.stdout))
    host, pistas = engano.mira_enlace(direccion)
    host = "" if "." not in host and not engano._ip(host) else host
    if not host and not pistas.fuertes:
        print("Eso no parece un enlace. Cópialo entero, entre comillas.", file=sys.stderr)
        return 3
    dueno = next((m.nombre for m in engano.MARCAS if engano.es_oficial(host, m)), "")
    if pistas.fuertes:
        color, titulo = ("rojo" if len(pistas.fuertes) > 1 or "enlace" in pistas.fuertes else "naranja"), "No entres. Tiene pinta de engaño."
    elif dueno or engano.es_oficial(host):
        color, titulo = "verde", f"Es de {dueno}." if dueno else "Es de una administración pública."
    else:
        color, titulo = "naranja", "No sé de quién es. Si no lo esperabas, no entres."
    print(f"\n{pinta(f'  {color.upper()}  ', '1;' + salida.COLOR[color])}  {pinta(titulo, '1')}\n")
    if host:
        base = engano.legible(engano.base_de(host)) if not engano._ip(host) else host
        print(f"  Lo que manda es:  {pinta(limpio(base, 100), '1')}")
    for t in pistas.textos + pistas.flojas:
        print(f"  {limpio(t)}")
    if color != "verde":
        print("\n  Entra por tu cuenta en la web o la app de siempre.\n  Si dudas, el 017 de INCIBE te ayuda gratis, todos los días de 8 a 23.")
    print()
    return codigo(color)


def _vigila(argumentos: list[str]) -> int:
    from . import vigilar

    p = argparse.ArgumentParser(prog="inquisitorium vigilar", description="Revisa lo que va llegando a una carpeta y te avisa si algo no va bien.")
    p.add_argument("carpeta", nargs="?", type=Path, help="por defecto, tu carpeta de descargas")
    p.add_argument("--apartar", action="store_true", help="saca de la carpeta lo que salga en rojo. No lo borra")
    p.add_argument("--sin-celda", action="store_true", help="sin aislar; solo si no puedes instalar bubblewrap")
    a = p.parse_args(argumentos)
    carpeta = (a.carpeta or vigilar.descargas()).expanduser()
    if not carpeta.is_dir():
        print(f"No existe la carpeta: {carpeta}", file=sys.stderr)
        return 3
    for m in motores.estado():
        if m.problema:
            print(f"Ojo, {m.nombre} {m.problema}. Hasta entonces nada saldrá en verde.", file=sys.stderr)
    try:
        if not a.sin_celda:
            comprobar_celda()
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
        vigilar.vigilar(carpeta, a.apartar, not a.sin_celda, di=lambda t: print(t, flush=True), ensena=lambda r: salida.terminal(r))
    except SinCelda as exc:
        print(f"{exc}\nSi no puedes, --sin-celda lo mira sin aislar.", file=sys.stderr)
        return 3
    except KeyboardInterrupt:
        print()
    return 0


def main(argumentos: list[str] | None = None) -> int:
    argumentos = sys.argv[1:] if argumentos is None else argumentos
    if argumentos == ["actualizar"]:
        return 0 if motores.actualizar() else 3
    if argumentos == ["estado"]:
        return ver_estado()
    if argumentos[:1] == ["enlace"] and len(argumentos) == 2:
        return ver_enlace(argumentos[1])
    if argumentos[:1] == ["vigilar"]:
        return _vigila(argumentos[1:])
    if not argumentos:
        opciones().print_help()
        return 3
    a = opciones().parse_args(argumentos)
    if a.pedir_clave:
        a.clave.append(getpass.getpass("Contraseña: "))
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
