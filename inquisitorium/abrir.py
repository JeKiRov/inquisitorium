"""Abre cada formato y saca lo que lleva dentro. Nunca ejecuta nada.

Regla de la casa: si algo no se puede abrir, o el índice dice una cosa y dentro hay otra, se apunta.
"""
from __future__ import annotations

import bz2
import email
import email.errors
import email.header
import email.policy
import json
import lzma
import mmap
import re
import shutil
import struct
import subprocess
import tarfile
import zlib
from pathlib import Path

from . import instalador, tallar
from .modelo import NARANJA, NOTA, Pieza, Tope
from .tipos import CONTENEDORES, EJECUTABLES, entropia, extension, tipo_de

TROZO = 1 << 20
CLAVES = ["infected", "malware", "virus", "1234", "12345", "123456", "password"]
SIETE = next((p for p in ("7zz", "7z", "7za") if shutil.which(p)), "")


def abrir(t, p: Pieza) -> None:
    """`t` es el taller (explorar.Taller): guarda hijos y vigila los límites."""
    if p.tam == 0:
        return
    with open(p.ruta, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as d:
        como = CONTENEDORES.get(p.tipo)
        if como:
            ABRIDORES[como](t, p, d)
        elif p.tipo in ("pe", "elf"):
            _programa(t, p, d)
        elif p.tipo == "cifrado":
            p.falla("Está cifrado")
        if p.tipo in ("ole", "rtf") or not como:
            if p.tipo in ("html", "xml", "texto", "rtf") or p.tipo in tallar.SCRIPTS or p.tipo in tallar.ACCESOS:
                _texto(t, p, d)
            elif p.tipo not in ("ole", "rtf", "pe", "elf"):
                _pegados(t, p, d)
                if p.tipo == "datos" and p.padre is None and not p.hijos and p.tam >= 1024 and entropia(d[:262144]) > 7.95 - 60 / p.tam:
                    p.falla("No sé qué es: parece cifrado, o comprimido con algo que no conozco")


# ── Archivos comprimidos ─────────────────────────────────────────────────

def _zip(t, p: Pieza, d) -> None:
    indice = _indice_zip(d)
    if indice is None:
        # Sin índice se reconstruye leyendo entrada por entrada.
        p.ve(NARANJA, "El ZIP no tiene índice o está dañado")
        indice = []
    if any(e["cifrado"] for e in indice):
        if _siete(t, p):
            return
        for e in indice:  # lo que no esté cifrado se saca igual
            if not e["cifrado"]:
                _entrada(t, p, d, e)
        return
    pendientes = [e for e in indice if not _entrada(t, p, d, e)]
    nombres = [e["nombre"].lower() for e in indice]
    if len(set(nombres)) < len(nombres) and p.nombre.lower().endswith(".zip"):
        p.ve(NARANJA, "Lleva dos archivos con el mismo nombre: cada programa enseña uno distinto")
    if pendientes and not _siete(t, p, avisa=False):
        for e in pendientes:
            p.falla(f"No se ha podido abrir «{e['nombre']}»")
    _sin_declarar(t, p, d, indice)


def _indice_zip(d) -> list[dict] | None:
    fin = d.rfind(b"PK\x05\x06")
    entradas, visto = [], set()
    if fin < 0:
        return None
    try:
        n, tam, inicio = struct.unpack_from("<HII", d, fin + 10)
        if inicio == 0xFFFFFFFF or n == 0xFFFF or tam == 0xFFFFFFFF:
            z64 = d.rfind(b"PK\x06\x06", 0, fin)
            if z64 >= 0:
                n, tam, inicio = struct.unpack_from("<QQQ", d, z64 + 32)
                fin = z64
        salto = fin - tam - inicio if fin - tam - inicio > 0 else 0  # bytes añadidos delante
        i = inicio + salto
        while d[i:i + 4] == b"PK\x01\x02":
            (_, _, marcas, metodo, _, _, _, comp, real, ln, lx, lc, _, _, _, donde) = struct.unpack_from("<HHHHHHIIIHHHHHII", d, i + 4)
            crudo, extra = d[i + 46:i + 46 + ln], d[i + 46 + ln:i + 46 + ln + lx]
            if 0xFFFFFFFF in (comp, real, donde):
                comp, real, donde = _zip64(extra, comp, real, donde)
            nombre = crudo.decode("utf-8" if marcas & 0x800 else "cp437", "replace")
            if (donde + salto) not in visto:
                visto.add(donde + salto)
                entradas.append(dict(nombre=nombre, crudo=crudo, cifrado=bool(marcas & 1), metodo=metodo, comp=comp, real=real, donde=donde + salto))
            i += 46 + ln + lx + lc
        return entradas if entradas or n == 0 else None
    except (struct.error, IndexError):
        return None


def _zip64(extra: bytes, comp, real, donde):
    i = 0
    while i + 4 <= len(extra):
        clave, largo = struct.unpack_from("<HH", extra, i)
        if clave == 1:
            valores = list(struct.unpack_from(f"<{min(largo, 24) // 8}Q", extra, i + 4))
            real = valores.pop(0) if real == 0xFFFFFFFF and valores else real
            comp = valores.pop(0) if comp == 0xFFFFFFFF and valores else comp
            donde = valores.pop(0) if donde == 0xFFFFFFFF and valores else donde
        i += 4 + largo
    return comp, real, donde


def _entrada(t, p: Pieza, d, e: dict) -> bool:
    i = e["donde"]
    if d[i:i + 4] != b"PK\x03\x04":
        p.falla(f"El índice habla de «{e['nombre']}», pero no está")
        return True
    ln, lx = struct.unpack_from("<HH", d, i + 26)
    e["datos"] = i + 30 + ln + lx
    e["hasta"] = e["datos"] + e["comp"]
    if e["nombre"].endswith("/") and e["real"] == 0:
        return True
    if d[i + 30:i + 30 + ln] != e["crudo"]:
        p.ve(NARANJA, f"«{e['nombre']}» tiene otro nombre en el índice del ZIP: es un truco para engañar a los antivirus")
    return _saca(t, p, d, e)


def _saca(t, p: Pieza, d, e: dict) -> bool:
    if e["metodo"] == 0:
        hijo = t.guardar(p, e["nombre"], _trozos(d, e["datos"], e["hasta"]))
    elif e["metodo"] in (8, 12, 14):
        if e["metodo"] == 14:
            largo = struct.unpack_from("<H", d, e["datos"] + 2)[0]
            filtro = lzma._decode_filter_properties(lzma.FILTER_LZMA1, d[e["datos"] + 4:e["datos"] + 4 + largo])
            motor, desde = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[filtro]), e["datos"] + 4 + largo
        else:
            motor, desde = zlib.decompressobj(-15) if e["metodo"] == 8 else bz2.BZ2Decompressor(), e["datos"]
        hijo = t.guardar(p, e["nombre"], _infla(motor, d, desde, e["hasta"]))
    else:
        return False
    if hijo is not None and hijo.tam != e["real"] and e["real"]:
        hijo.falla("Está dañado o incompleto dentro del ZIP")
    e["fin"] = e["hasta"]
    return True


def _trozos(d, desde: int, hasta: int):
    for i in range(desde, min(hasta, len(d)), TROZO):
        yield d[i:min(i + TROZO, hasta)]


def _infla(motor, d, desde: int, hasta: int):
    """Descomprime por trozos. Si el dato está dañado, entrega lo que haya salido."""
    try:
        for trozo in _trozos(d, desde, hasta):
            if isinstance(motor, type(zlib.decompressobj())):
                while trozo:
                    yield motor.decompress(trozo, TROZO)
                    trozo = motor.unconsumed_tail
            else:
                yield motor.decompress(trozo, TROZO)
                while not motor.eof and not motor.needs_input:
                    yield motor.decompress(b"", TROZO)
            if motor.eof:
                return
    except (zlib.error, OSError, lzma.LZMAError, EOFError):
        return


def _sin_declarar(t, p: Pieza, d, indice: list[dict]) -> None:
    """Entradas que están en el ZIP pero no en su índice. Un programa las enseña y otro no."""
    tramos = sorted((e["donde"], e.get("hasta", e["donde"])) for e in indice)
    i, k, halladas = 0, 0, 0
    while (i := d.find(b"PK\x03\x04", i)) >= 0:
        while k < len(tramos) and tramos[k][1] <= i and tramos[k][0] != i:
            k += 1
        dentro = k < len(tramos) and tramos[k][0] <= i < max(tramos[k][1], tramos[k][0] + 1)
        if dentro:
            i = max(tramos[k][1], i + 4)
            continue
        if not tallar.cabecera_zip(d, i):
            i += 4
            continue
        _, marcas, metodo, _, _, _, comp, real, ln, lx = struct.unpack_from("<HHHHHIIIHH", d, i + 4)
        nombre = d[i + 30:i + 30 + ln].decode("utf-8", "replace")
        datos = i + 30 + ln + lx
        if not nombre.endswith("/"):
            halladas += 1
            if halladas > 200:
                p.falla("Hay demasiadas entradas sin declarar")
                return
            if indice and not p.tallada:  # en mitad de otro archivo puede haber varios ZIP seguidos
                p.ve(NARANJA, "Dentro hay archivos que el índice del ZIP no menciona")
            if marcas & 1:
                p.falla(f"«{nombre}» está cifrado")
            elif not _saca(t, p, d, dict(nombre=nombre, metodo=metodo, datos=datos, hasta=datos + comp if comp else len(d), real=real)):
                p.falla(f"No se ha podido abrir «{nombre}»")
        i = datos + comp if comp and datos + comp <= len(d) else i + 4


def _tar(t, p: Pieza, d) -> None:
    visto = 0
    try:
        with tarfile.open(p.ruta, "r:", ignore_zeros=True, errorlevel=0) as tar:
            for m in tar:
                if d[visto:m.offset].strip(b"\0"):
                    p.falla("El TAR está dañado: hay partes que no se entienden")
                    t.guardar(p, "trozo suelto", [d[visto:m.offset]])
                visto = m.offset_data + (m.size + 511) // 512 * 512 if m.isreg() else m.offset_data
                if m.isreg() or m.issparse():
                    f = tar.extractfile(m)
                    if f is not None:
                        t.guardar(p, m.name, iter(lambda f=f: f.read(TROZO), b""))
    except (tarfile.TarError, OSError, ValueError, EOFError, OverflowError):
        p.falla("El TAR está dañado: solo se ha mirado una parte")
    if d[visto:].strip(b"\0"):
        p.falla("El TAR está dañado: hay partes que no se entienden")
        t.guardar(p, "trozo suelto", [d[visto:]])


def _flujo(t, p: Pieza, d) -> None:
    fabrica = {"gzip": lambda: zlib.decompressobj(31), "bzip2": bz2.BZ2Decompressor, "xz": lzma.LZMADecompressor}[p.tipo]
    nombre = re.sub(r"\.(gz|bz2|xz)$", "", p.nombre, flags=re.I)
    nombre = re.sub(r"\.(tgz|tbz2?|txz)$", ".tar", nombre, flags=re.I)
    estado = {"i": 0, "mal": False}

    def salida():
        motor = fabrica()
        while estado["i"] < len(d):
            trozo = d[estado["i"]:estado["i"] + TROZO]
            try:
                if p.tipo == "gzip":
                    pendiente = trozo
                    while pendiente and not motor.eof:
                        yield motor.decompress(pendiente, TROZO)
                        pendiente = motor.unconsumed_tail
                else:
                    yield motor.decompress(trozo, TROZO)
                    while not motor.eof and not motor.needs_input:
                        yield motor.decompress(b"", TROZO)
            except (zlib.error, OSError, lzma.LZMAError, EOFError):
                estado["mal"] = True
                return
            estado["i"] += len(trozo)
            if motor.eof:
                estado["i"] -= len(motor.unused_data)
                # Puede venir otro trozo comprimido detrás.
                if tipo_de(d[estado["i"]:estado["i"] + 64], b"", 64) != p.tipo:
                    return
                motor = fabrica()
        estado["mal"] = not motor.eof

    hijo = t.guardar(p, nombre if nombre != p.nombre else p.nombre + " (contenido)", salida())
    if estado["mal"]:
        (hijo or p).falla("Está dañado o incompleto: solo se ha mirado una parte")
    resto = d[estado["i"]:]
    if not estado["mal"] and resto.strip(b"\0"):
        t.guardar(p, "datos al final", [resto])


def _orden(t, p: Pieza, d) -> None:
    programa = {"zstd": "zstd", "lz4": "lz4", "lzip": "lzip"}[p.tipo]
    if not shutil.which(programa):
        if not _siete(t, p, avisa=False):
            p.falla(f"Falta el programa «{programa}» para abrirlo")
        return
    proceso = subprocess.Popen([programa, "-dc", "--", str(p.ruta)], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        nombre = re.sub(r"\.(zst|zstd|lz4|lz)$", "", p.nombre, flags=re.I)
        hijo = t.guardar(p, nombre if nombre != p.nombre else nombre + " (contenido)", iter(lambda: proceso.stdout.read(TROZO), b""))
    finally:
        proceso.stdout.close()
        try:
            codigo = proceso.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proceso.kill()
            codigo = proceso.wait()
    if codigo:
        (hijo or p).falla("Está dañado o incompleto: solo se ha mirado una parte")


def _siete(t, p: Pieza, avisa: bool = True, tipo: str = "") -> bool:
    """Saca todo con 7-Zip y cuadra lo que dice el índice con lo que ha salido."""
    if not SIETE:
        if avisa:
            p.falla("Falta 7-Zip para abrirlo")
        return False
    forma = [f"-t{tipo}"] if tipo else []
    lista = _lista_siete(p.ruta, "", forma)
    if lista["salta"]:
        # 7-Zip entra solo en la parte principal y calla lo demás: en un .deb, los scripts de instalación.
        forma = [f"-t{lista['salta']}"]
        lista = _lista_siete(p.ruta, "", forma)
    clave, claves = "", t.claves_para(p)
    if lista["cifrado"]:
        for clave in claves:
            if _acierta(p.ruta, clave, forma):
                break
        else:
            if avisa or p.tipo == "zip":
                p.falla("Está cifrado con contraseña")
            return p.tipo != "zip"
        p.clave = clave
        lista = _lista_siete(p.ruta, clave, forma)
        if clave in CLAVES[:3] and clave not in t.claves:
            p.ve(NARANJA, f"Se abre con «{clave}», la contraseña con la que se comparten las muestras de virus")
    elif lista["error"] and not lista["archivos"]:
        if avisa:
            p.falla("No se ha podido abrir: está dañado o usa una variante que no conozco")
        return False
    if lista["bytes"] > t.limites.total - t.gastado:
        p.falla("Descomprimido ocupa más que el límite")
        raise Tope(p.nombre)
    destino = t.carpeta(p)
    tope = min(600, t.segundos_quedan())
    try:
        r = subprocess.run([SIETE, "x", "-y", "-aou", "-bd", "-bso0", "-bsp0", *forma, f"-p{clave}", f"-o{destino}", "--", str(p.ruta)],
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=tope)
        quejas = "\n".join(x for x in r.stderr.decode("utf-8", "replace").splitlines() if not re.search(r"\blink\b", x, re.I))  # los enlaces no se siguen nunca
    except subprocess.TimeoutExpired:
        quejas = "tiempo"
        p.falla("Tarda demasiado en descomprimirse")
    if p.tipo == "rar" and "Unsupported Method" in quejas and shutil.which("unrar"):
        quejas = _unrar(p, clave, destino, tope)
    sacados = t.recoger(p, destino)
    if lista["roto"] and p.tipo not in EJECUTABLES:
        p.falla("Está dañado: puede faltar contenido")
    elif not sacados and not lista["entradas"] and p.tam > 200 and avisa:
        p.falla("Parece un comprimido, pero no sale nada de dentro")
    if lista["sobra"] and p.tipo not in EJECUTABLES and (resto := d_cola(p, lista["sobra"])).strip(b"\0"):
        hijo = t.guardar(p, "datos al final", [resto])
        if hijo and hijo.tipo not in CONTENEDORES and hijo.tipo not in EJECUTABLES and resto[:2] != b"\x30\x82":  # 30 82: una firma digital
            p.falla(f"Detrás lleva {len(resto)} bytes que no se entienden")
    if "Unsupported Method" in quejas:
        p.falla("Usa una compresión que 7-Zip no sabe leer" + (" (instala 7zip-rar o unrar)" if p.tipo == "rar" else ""))
    elif "Wrong password" in quejas:
        p.falla("Tiene archivos cifrados con otra contraseña")
    elif sacados < lista["archivos"]:
        p.falla(f"Su índice dice {lista['archivos']} archivo{'s' * (lista['archivos'] != 1)} y solo {'ha salido' if sacados == 1 else 'han salido'} {sacados}")
    elif re.search(r"(Data|CRC) (E|e)rror|Unexpected end|Headers Error", quejas) or r.returncode == 2 and re.search(r"^ERROR", quejas, re.M):
        p.falla("Está dañado: puede faltar contenido")
    return True


def _unrar(p: Pieza, clave: str, destino: Path, tope: float) -> str:
    """Hay versiones de 7-Zip sin el lector de RAR: ven los nombres, pero sacan archivos vacíos."""
    shutil.rmtree(destino)
    destino.mkdir()
    try:
        r = subprocess.run(["unrar", "x", "-y", "-o+", "-idq", f"-p{clave or '-'}", "--", str(p.ruta), f"{destino}/"], stdin=subprocess.DEVNULL, capture_output=True, timeout=tope)
    except subprocess.TimeoutExpired:
        p.falla("Tarda demasiado en descomprimirse")
        return ""
    return "" if r.returncode == 0 else "Data Error"


def d_cola(p: Pieza, largo: int) -> bytes:
    with open(p.ruta, "rb") as f:
        f.seek(max(0, p.tam - largo))
        return f.read(256 * TROZO)


def _lista_siete(ruta: Path, clave: str, forma: list[str]) -> dict:
    try:
        r = subprocess.run([SIETE, "l", "-slt", *forma, f"-p{clave}", "--", str(ruta)], stdin=subprocess.DEVNULL, capture_output=True, timeout=120)
    except subprocess.TimeoutExpired:
        return dict(archivos=0, bytes=0, cifrado=False, error=True, roto=True, sobra=0, entradas=0, salta="")
    texto = r.stdout.decode("utf-8", "replace")
    todo = texto + r.stderr.decode("utf-8", "replace")
    cabeza, _, cuerpo = texto.partition("----------\n")
    rutas, bytes_ = [], 0
    for bloque in cuerpo.split("\n\n"):
        m = re.search(r"^Path = (.*)", bloque, re.M)
        if m and not re.search(r"^(Folder = \+|Attributes = D|Symbolic Link = .)", bloque, re.M):
            rutas.append(m[1])
            if m := re.search(r"^Size = (\d+)", bloque, re.M):
                bytes_ += int(m[1])
    # En los CHM y las imágenes de disco hay entradas que son carpetas sin decirlo.
    carpetas = {r[:i] for r in rutas for i, c in enumerate(r) if c == "/"}
    archivos = sum(r not in carpetas for r in rutas)
    sobra = re.search(r"^Tail Size = (\d+)", cabeza, re.M)
    capas = re.findall(r"^Type = (\w+)", cabeza, re.M)
    return dict(archivos=archivos, salta=capas[0] if len(capas) > 1 else "", bytes=bytes_, entradas=cuerpo.count("Path = "), roto="ERRORS:" in cabeza or bool(re.search(r"^Errors: [1-9]", texto, re.M)), sobra=int(sobra[1]) if sobra else 0, cifrado="Encrypted = +" in cuerpo or bool(re.search(r"encrypted archive|Wrong password", todo)),
                error=r.returncode != 0)


def _acierta(ruta: Path, clave: str, forma: list[str]) -> bool:
    r = subprocess.run([SIETE, "t", "-bso0", "-bsp0", *forma, f"-p{clave}", "--", str(ruta)], stdin=subprocess.DEVNULL, capture_output=True, timeout=300)
    if b"Unsupported Method" in r.stderr + r.stdout and shutil.which("unrar"):
        r = subprocess.run(["unrar", "t", "-idq", f"-p{clave or '-'}", "--", str(ruta)], stdin=subprocess.DEVNULL, capture_output=True, timeout=300)
    return r.returncode == 0


def _guion_rpm(t, p: Pieza, d) -> None:
    """Los scripts que un .rpm ejecuta al instalarse van en su cabecera."""
    i = 96
    try:
        for n in range(2):
            if d[i:i + 3] != b"\x8e\xad\xe8":
                raise ValueError
            cuantos, largo = struct.unpack_from(">II", d, i + 8)
            fin = i + 16 + cuantos * 16 + largo
            if n:
                _guion(t, p, d[i:fin])
            i = fin + (-fin % 8)
    except (struct.error, ValueError):
        p.falla("No se ha podido leer lo que hace el paquete al instalarse")


def _con_siete(t, p: Pieza, d) -> None:
    if p.tipo == "rpm":
        _guion_rpm(t, p, d)
    _siete(t, p)


# ── Programas ─────────────────────────────────────────────────────────────

def _programa(t, p: Pieza, d) -> None:
    if (i := d.rfind(b"MEI\x0c\x0b\x0a\x0b\x0e")) >= 0 and _pyinstaller(t, p, d, i):
        return
    if p.tipo == "pe":
        if d.find(b"\xef\xbe\xad\xdeNullsoftInst") >= 0:
            p.ve(NOTA, "Es un instalador NSIS")
            _guion(t, p, instalador.nsis(d))
            if not _siete(t, p, avisa=False, tipo="nsis"):
                p.falla("Es un instalador que no se ha podido abrir")
            return
        if d.find(b"Inno Setup Setup Data") >= 0:
            p.ve(NOTA, "Es un instalador Inno Setup")
            _guion(t, p, instalador.inno(d))
            _inno(t, p)
            return
        if d.find(bytes.fromhex("a3484bbe986c4aa9994c530a86d6487d")) >= 0:
            p.falla("Es un programa AutoIt: lleva un script compilado que no sé leer")
    antes = p.hijos
    _pegados(t, p, d)
    if p.tipo == "pe" and p.hijos == antes and not p.fallos:
        _cola_opaca(p, d)


def _guion(t, p: Pieza, datos: bytes) -> None:
    if not datos:
        p.falla("No se ha podido leer lo que hace el instalador al ejecutarse")
    elif hijo := t.guardar(p, "guion del instalador", [datos]):
        hijo.tipo = "guion"


def _cola_opaca(p: Pieza, d) -> None:
    """Datos comprimidos o cifrados pegados detrás del programa que no se reconocen."""
    import pefile

    try:
        pe = pefile.PE(data=d, fast_load=True)
        inicio = pe.get_overlay_data_start_offset()
        firma = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    except (pefile.PEFormatError, IndexError, AttributeError):
        return
    if inicio is None:
        return
    fin = firma.VirtualAddress if firma.Size and firma.VirtualAddress > inicio else len(d)
    if inicio == firma.VirtualAddress or fin - inicio < 65536:
        return
    muestra = d[inicio:inicio + 65536] + d[max(inicio, fin - 65536):fin]
    if entropia(muestra) > 7.6:
        p.falla(f"Lleva {(fin - inicio) / 1e6:.1f} MB comprimidos o cifrados que no sé abrir")


def _inno(t, p: Pieza) -> None:
    if not shutil.which("innoextract"):
        p.falla("Es un instalador Inno Setup y falta el programa «innoextract» para abrirlo")
        return
    destino = t.carpeta(p)
    r = subprocess.run(["innoextract", "--silent", "--collisions=rename", "-d", str(destino), str(p.ruta)],
                       stdin=subprocess.DEVNULL, capture_output=True, timeout=600)
    if not t.recoger(p, destino) or r.returncode:
        p.falla("Es un instalador que no se ha podido abrir entero")


def _pyinstaller(t, p: Pieza, d, i: int) -> bool:
    """Programa hecho con PyInstaller: un ejecutable con Python y sus módulos dentro."""
    try:
        largo, indice, tam, _version = struct.unpack_from(">IIII", d, i + 8)
        inicio = i + (88 if len(d) >= i + 88 and largo > 88 else 24) - largo
        if inicio < 0 or not 0 < tam < 50_000_000:
            inicio = i + 24 - largo
        k, fin, sacados = inicio + indice, inicio + indice + tam, 0
        while k + 18 <= fin:
            n, donde, comp, _real, zlibado = struct.unpack_from(">IIIIB", d, k)
            if n < 18 or n > 4096:
                break
            clase = chr(d[k + 17])
            nombre = d[k + 18:k + n].split(b"\0", 1)[0].decode("utf-8", "replace") or "sin nombre"
            datos = d[inicio + donde:inicio + donde + comp]
            contenido = _infla(zlib.decompressobj(), datos, 0, len(datos)) if zlibado else [datos]
            if clase in "sSmM":
                nombre += ".pyc"
            hijo = t.guardar(p, nombre, contenido)
            sacados += 1
            if clase in "zZ" and hijo is not None:
                _pyz(t, hijo)
            k += n
    except (struct.error, IndexError):
        return False
    if sacados:
        p.ve(NOTA, "Es un programa de Python empaquetado con PyInstaller")
    return bool(sacados)


def _pyz(t, p: Pieza) -> None:
    """Los módulos van uno detrás de otro, comprimidos. Se sacan sin interpretar el índice, que es código."""
    d = p.ruta.read_bytes()
    i, junto = 0, []
    while (i := d.find(b"\x78", i)) >= 0:
        if d[i + 1:i + 2] in (b"\x9c", b"\xda", b"\x01"):
            motor = zlib.decompressobj()
            try:
                junto.append(motor.decompress(d[i:], 32 * TROZO))
                i = len(d) - len(motor.unused_data) if motor.eof else i + 2
                continue
            except zlib.error:
                pass
        i += 1
    if junto:
        t.guardar(p, "modulos.pyc", junto)
    else:
        p.falla("Los módulos de Python van cifrados")


def _pegados(t, p: Pieza, d) -> None:
    for i, tipo in tallar.escondidos(d, p.tipo):
        if p.tipo in EJECUTABLES:
            p.ve(NOTA, f"Lleva dentro otro archivo ({tipo})")
        else:
            peligro = tipo in EJECUTABLES
            p.ve(NARANJA if p.tipo != "datos" else NOTA, f"Tiene un archivo escondido detrás ({tipo})" if not peligro else f"Tiene un programa escondido dentro ({tipo})")
        if hija := t.guardar(p, f"escondido en {i}.{tipo}", _trozos(d, i, len(d))):
            hija.tallada = True


# ── Documentos ────────────────────────────────────────────────────────────

def _ole(t, p: Pieza, d) -> None:
    import olefile
    from .macros import descomprime_vba

    try:
        ole = olefile.OleFileIO(d[:])
    except Exception:
        p.falla("El documento está dañado")
        return
    if len(d) % 512 > 2 or any("transaction" not in str(x[1]) for x in ole.parsing_issues):
        p.falla("El documento está dañado: puede faltar algo")
    with ole:
        nombres = ole.listdir(streams=True, storages=False)
        planos = {"/".join(n).lower(): n for n in nombres}
        if "encryptedpackage" in planos or _cifrado_antiguo(ole, planos):
            _descifra(t, p, d)
            return
        for parte in ("workbook", "book"):
            if parte in planos and _excel4(ole.openstream(planos[parte]).read()):
                p.ve(NARANJA, "Lleva macros de las antiguas (Excel 4), muy usadas para colar virus", "xlm")
        if any(n[0].startswith("__substg1.0_") for n in nombres):
            _outlook(t, p, ole, nombres)
            return
        msi = ole.root is not None and ole.root.clsid.upper().startswith("000C1084")
        for ruta in nombres:
            nombre = _nombre_msi(ruta[-1]) if msi else ruta[-1]
            try:
                datos = ole.openstream(ruta).read()
            except Exception:
                p.falla(f"No se ha podido leer una parte del documento ({_limpio(nombre)})")
                continue
            if not datos:
                continue
            bajo = nombre.lower()
            if msi and nombre == "_StringData":  # aquí están las órdenes que lanza al instalarse
                _guion(t, p, datos)
                continue
            if bajo == "\x01ole10native":
                interno, carga = _native(datos)
                p.ve(NARANJA if extension(interno) in ("exe", "scr", "js", "vbs", "bat", "cmd", "ps1", "lnk", "hta", "jar", "msi") else NOTA, f"Lleva incrustado «{interno}»")
                t.guardar(p, interno, [carga])
                continue
            if len(ruta) > 1 and ruta[-2].lower() == "vba" and bajo not in ("dir", "_vba_project") and not bajo.startswith("__srp"):
                codigo = descomprime_vba(datos)
                if codigo:
                    t.guardar(p, f"macro {_limpio(nombre)}.bas", [codigo])
                elif b"\x01" in datos and len(datos) > 100:
                    p.falla(f"La macro «{_limpio(nombre)}» no se puede leer")
                continue
            if bajo == "powerpoint document":
                _objetos_ppt(t, p, datos)
            tipo = tipo_de(datos[:65536], datos[-1024:], len(datos))
            if tipo in tallar.INTERESA or msi and tipo in ("texto", "xml"):
                t.guardar(p, _limpio(nombre) if extension(nombre) else f"{_limpio(nombre) or 'parte'}.{tipo}", [datos])
            elif not msi and len(datos) > 64:
                for i, dentro in tallar.escondidos(datos, "datos", 0)[:4]:
                    if hija := t.guardar(p, f"{_limpio(nombre) or 'parte'} en {i}.{dentro}", [datos[i:]]):
                        hija.tallada = True


def _outlook(t, p: Pieza, ole, nombres: list[list[str]], dentro: tuple[str, ...] = (), nivel: int = 0) -> None:
    """Un correo guardado desde Outlook (.msg): se rehace como un correo normal, con sus adjuntos y sus nombres."""
    p.tipo = "outlook"
    campos: dict[str, bytes] = {}
    adjuntos: dict[str, dict[str, bytes]] = {}
    metidos: set[str] = set()
    for ruta in nombres:
        if tuple(ruta[:len(dentro)]) != dentro:
            continue
        resto = ruta[len(dentro):]
        ficha = resto[-1].lower().removeprefix("__substg1.0_")
        if len(resto) == 1 and re.fullmatch(r"(007d|0037|0c1a|0c1f|5d01|1000|1013)(001f|001e|0102)", ficha):
            campos[ficha[:4]] = _texto_msg(ole.openstream(ruta).read(), ficha[4:])
        elif len(resto) > 1 and resto[0].lower().startswith("__attach"):
            if len(resto) == 2 and re.fullmatch(r"(3701|3704|3707)(001f|001e|0102)", ficha):
                crudo = ole.openstream(ruta).read()
                adjuntos.setdefault(resto[0], {})[ficha[:4]] = crudo if ficha[:4] == "3701" else _texto_msg(crudo, ficha[4:])
            elif resto[1].lower() == "__substg1.0_3701000d":  # un correo dentro de otro
                metidos.add(resto[0])
    cabeceras = campos.get("007d", b"")
    if not cabeceras:
        nombre, direccion = (campos.get(k, b"").decode("utf-8", "replace") for k in ("0c1a", "0c1f"))
        direccion = campos.get("5d01", b"").decode("utf-8", "replace") or direccion
        cabeceras = f'From: "{re.sub(chr(34), "", nombre)}" <{direccion}>\nSubject: {campos.get("0037", b"").decode("utf-8", "replace")}'.encode()
    cabeceras = re.sub(rb"(?im)^(content-|mime-version)[^\n]*(\n[ \t][^\n]*)*\n?", b"", cabeceras.replace(b"\r", b"").strip() + b"\n")
    pagina, texto = campos.get("1013", b""), campos.get("1000", b"")
    t.guardar(p, "mensaje.eml", [cabeceras.rstrip(b"\n") + b"\nMIME-Version: 1.0\nContent-Type: text/" + (b"html" if pagina else b"plain") + b"; charset=utf-8\nContent-Transfer-Encoding: 8bit\n\n" + (pagina or texto)])
    t.anota_claves(p, texto + b"\n" + pagina)
    for cual, a in adjuntos.items():
        nombre = (a.get("3707") or a.get("3704") or b"").decode("utf-8", "replace").split("\0", 1)[0] or "adjunto"
        if "3701" in a:
            t.guardar(p, nombre, [a["3701"]])
    for cual in sorted(metidos):
        if nivel < 8:
            _outlook(t, p, ole, nombres, (*dentro, cual, "__substg1.0_3701000D"), nivel + 1)
        else:
            p.falla("Lleva demasiados correos uno dentro de otro")


def _texto_msg(datos: bytes, tipo: str) -> bytes:
    if tipo == "001f":
        return datos.decode("utf-16-le", "replace").rstrip("\0").encode("utf-8")
    try:
        return datos.rstrip(b"\0").decode("utf-8").encode()
    except UnicodeDecodeError:
        return datos.rstrip(b"\0").decode("cp1252", "replace").encode("utf-8")


LETRAS_MSI = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"


def _nombre_msi(nombre: str) -> str:
    """Los MSI guardan los nombres de sus partes con dos letras en cada carácter."""
    letras = []
    for c in nombre:
        n = ord(c)
        if 0x3800 <= n < 0x4800:
            letras += [LETRAS_MSI[(n - 0x3800) & 63], LETRAS_MSI[(n - 0x3800) >> 6]]
        elif 0x4800 <= n < 0x4840:
            letras.append(LETRAS_MSI[n - 0x4800])
        elif n != 0x4840:
            letras.append(c)
    return "".join(letras)


def _limpio(nombre: str) -> str:
    return re.sub(r"[^\w .-]", "", nombre)[:60]


def _native(datos: bytes) -> tuple[str, bytes]:
    try:
        i = 6
        textos = []
        for _ in range(2):
            j = datos.index(b"\0", i)
            textos.append(datos[i:j].decode("cp1252", "replace"))
            i = j + 1
        i += 4
        largo = struct.unpack_from("<I", datos, i)[0]
        i += 4 + largo
        tam = struct.unpack_from("<I", datos, i)[0]
        return re.split(r"[\\/]", textos[0])[-1] or "incrustado", datos[i + 4:i + 4 + tam]
    except (ValueError, struct.error):
        return "incrustado", datos[4:]


def _cifrado_antiguo(ole, planos: dict) -> bool:
    """Los .doc, .xls y .ppt cifrados lo dicen en un campo de su cabecera."""
    try:
        if "worddocument" in planos:
            return bool(ole.openstream(planos["worddocument"]).read(12)[11] & 1)
        for parte in ("workbook", "book"):
            if parte in planos:
                datos, i = ole.openstream(planos[parte]).read(4096), 0
                while i + 4 <= len(datos):
                    que, largo = struct.unpack_from("<HH", datos, i)
                    if que == 0x2F:
                        return True
                    i += 4 + largo
        if "current user" in planos:
            return ole.openstream(planos["current user"]).read(16)[12:16] == b"\xdf\xc4\xd1\xf3"
    except (OSError, IndexError):
        pass
    return False


def _objetos_ppt(t, p: Pieza, datos: bytes) -> None:
    for m in re.finditer(rb"\x10\x00\x11\x10(....)", datos, re.S):
        objeto = _zlib_hasta(datos[m.end() + 4:])
        if len(objeto) >= 512:
            t.guardar(p, "objeto incrustado.ole", [objeto])
        elif datos[m.end() + 4:m.end() + 5] == b"\x78":
            p.falla("Un objeto incrustado está dañado")


def _zlib_hasta(datos: bytes) -> bytes:
    """Lo que se pueda sacar: PowerPoint a veces deja el final mal cerrado y lo abre igual."""
    motor, salida = zlib.decompressobj(), bytearray()
    try:
        return motor.decompress(datos, 64 * TROZO)
    except zlib.error:
        motor = zlib.decompressobj()
    for i in range(0, len(datos), 1):
        try:
            salida += motor.decompress(datos[i:i + 1])
        except zlib.error:
            break
        if len(salida) > 64 * TROZO:
            break
    return bytes(salida)


def _excel4(datos: bytes) -> bool:
    """¿Hay hojas de macros Excel 4? Lo dice el registro BOUNDSHEET."""
    i, vueltas = 0, 0
    while i + 4 <= len(datos) and vueltas < 5000:
        que, largo = struct.unpack_from("<HH", datos, i)
        if que == 0x85 and largo > 6 and datos[i + 9] == 1:
            return True
        if que == 0x0A:  # fin de la parte general
            return False
        i, vueltas = i + 4 + largo, vueltas + 1
    return False


def _descifra(t, p: Pieza, d) -> None:
    """Office cifrado. Excel abre sin preguntar los que llevan su clave de fábrica: un truco muy usado."""
    import io

    import msoffcrypto

    p.falla("El documento está cifrado con contraseña")
    for clave in ["VelvetSweatshop", *t.claves_para(p)]:
        salida = io.BytesIO()
        try:
            documento = msoffcrypto.OfficeFile(io.BytesIO(d[:]))
            documento.load_key(password=clave)
            documento.decrypt(salida)
        except Exception:
            continue
        if tipo_de(salida.getvalue()[:65536], b"", len(salida.getvalue())) not in ("zip", "ole"):
            continue
        p.fallos.remove("El documento está cifrado con contraseña")
        p.clave = clave
        if clave == "VelvetSweatshop":
            p.ve(NARANJA, "Está cifrado con la clave de fábrica de Excel: se abre solo y así esquiva a los antivirus")
        t.guardar(p, "documento descifrado", [salida.getvalue()])
        return


def _activemime(t, p: Pieza, d) -> None:
    """Las macros que van dentro de un documento guardado como página web o XML."""
    if (i := d.find(b"\x78", 0x20)) < 0 or len(dentro := _zlib_hasta(d[i:])) < 512:
        p.falla("Las macros están dañadas")
    else:
        t.guardar(p, "macros.ole", [dentro])


def _rtf(t, p: Pieza, d) -> None:
    datos = d[:]
    if b"}" not in datos[-64:]:
        p.falla("El documento está cortado: puede faltar algo")
    for m in re.finditer(rb"\\objdata", datos):
        trozo = datos[m.end():m.end() + 40_000_000]
        # Se quitan los adornos con los que se esconde el objeto: \*\algo, \'xx, espacios y llaves anidadas.
        limpio = bytearray()
        hondo = 0
        for parte in re.finditer(rb"\\'..|\\[a-z*]+-?\d* ?|[{}]|[0-9A-Fa-f]+|.", trozo, re.S | re.I):
            v = parte.group()
            if v == b"{":
                hondo += 1
            elif v == b"}":
                hondo -= 1
                if hondo < 0:
                    break
            elif hondo == 0 and re.fullmatch(rb"[0-9A-Fa-f]+", v):
                limpio += v
        carga = bytes.fromhex(limpio[:len(limpio) // 2 * 2].decode())
        if b"equation" in carga[:200].lower():
            p.ve(NARANJA, "Lleva una fórmula antigua de Word, muy usada para colar virus (CVE-2017-11882)")
        inicio = carga.find(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
        if inicio >= 0:
            t.guardar(p, "objeto incrustado.ole", [carga[inicio:]])
        elif len(carga) > 20:
            nombre, contenido = _paquete(carga)
            t.guardar(p, nombre, [contenido])


def _paquete(carga: bytes) -> tuple[str, bytes]:
    """OLE 1.0: versión, tipo, clase, tema, elemento y datos."""
    try:
        i, clase = 8, ""
        for k in range(3):
            largo = struct.unpack_from("<I", carga, i)[0]
            if k == 0:
                clase = carga[i + 4:i + 4 + largo].rstrip(b"\0").decode("latin-1")
            i += 4 + largo
        tam = struct.unpack_from("<I", carga, i)[0]
        datos = carga[i + 4:i + 4 + tam]
        if clase.lower() == "package":
            return _native(b"\0\0\0\0" + datos)
        return "objeto incrustado", datos
    except struct.error:
        return "objeto incrustado", carga


def _pdf(t, p: Pieza, d) -> None:
    import pikepdf

    claves = ["", *t.claves_para(p)]
    pdf = None
    for clave in claves:
        try:
            pdf = pikepdf.open(p.ruta, password=clave, suppress_warnings=True)
            break
        except pikepdf.PasswordError:
            continue
        except Exception:
            break
    else:
        p.falla("El PDF está cifrado con contraseña")
    if pdf is not None:
        if d.rfind(b"%%EOF") < 0:
            p.falla("El PDF está cortado: puede faltar algo")
        ilegibles = 0
        with pdf:
            for n, objeto in enumerate(pdf.objects):
                if n > 200_000:
                    p.falla("El PDF tiene demasiadas partes")
                    break
                try:
                    _objeto_pdf(t, p, objeto, pikepdf)
                except Tope:
                    raise
                except Exception:
                    ilegibles += isinstance(objeto, pikepdf.Stream)
        if ilegibles:
            p.falla(f"El PDF tiene {ilegibles} parte{'s' if ilegibles > 1 else ''} que no se pueden leer")
        return
    # Roto o cifrado: al menos se saca lo que se pueda a mano.
    if not p.fallos:
        p.falla("El PDF está dañado: se ha mirado a mano y puede faltar algo")
    for m in re.finditer(rb"stream\r?\n", d):
        fin = d.find(b"endstream", m.end())
        if fin < 0:
            break
        crudo = d[m.end():fin]
        try:
            crudo = zlib.decompressobj().decompress(crudo, 32 * TROZO)
        except zlib.error:
            pass
        _parte_pdf(t, p, crudo, "parte del PDF")


def _objeto_pdf(t, p: Pieza, o, pikepdf) -> None:
    if isinstance(o, pikepdf.Array):
        return
    if isinstance(o, (pikepdf.Dictionary, pikepdf.Stream)):
        for clave in ("/JS",):
            if clave in o:
                js = o[clave]
                codigo = js.read_bytes() if isinstance(js, pikepdf.Stream) else str(js).encode("utf-8", "replace")
                t.guardar(p, "javascript del pdf.js", [codigo])
                p.ve(NOTA, "El PDF lleva JavaScript")
        if o.get("/S") == "/Launch" or "/Launch" in o:
            p.ve(NARANJA, "El PDF intenta abrir un programa")
        if "/EF" in o:
            nombre = str(o.get("/UF", o.get("/F", "adjunto")))
            for clave in o["/EF"].keys():
                p.ve(NOTA, f"El PDF lleva adjunto «{nombre}»")
                t.guardar(p, nombre, [o["/EF"][clave].read_bytes()])
                break
        # Acciones escritas dentro de otro objeto
        for clave in ("/OpenAction", "/AA", "/A"):
            if clave in o and isinstance(o[clave], pikepdf.Dictionary):
                _objeto_pdf(t, p, o[clave], pikepdf)
                if clave != "/A" and o[clave].get("/S") == "/JavaScript":
                    p.ve(NOTA, "El JavaScript del PDF se ejecuta solo al abrirlo")
    if isinstance(o, pikepdf.Stream) and "/JS" not in o:
        if str(o.get("/Subtype", "")) == "/Image" and str(o.get("/Filter", "")) in ("/DCTDecode", "/JPXDecode"):
            return
        try:
            datos = o.read_bytes()
        except Exception:
            datos = o.read_raw_bytes()
        _parte_pdf(t, p, datos, "parte del PDF")


def _parte_pdf(t, p: Pieza, datos: bytes, nombre: str) -> None:
    tipo = tipo_de(datos[:65536], datos[-1024:], len(datos))
    if tipo in tallar.INTERESA and tipo not in ("html", "correo", "disco", "cpio"):
        t.guardar(p, f"{nombre}.{tipo}", [datos])


def _correo(t, p: Pieza, d) -> None:
    datos = d[:]
    mensajes = re.split(rb"(?m)^(?=From \S+.*\d{4}\r?$)", datos) if datos[:5] == b"From " else [datos]
    for bruto in mensajes:
        if not bruto.strip():
            continue
        if bruto[:5] == b"From ":
            bruto = bruto.split(b"\n", 1)[-1]
        # Con basura delante de la primera cabecera, Python lo da todo por texto y no ve los adjuntos.
        if primera := re.search(rb"(?mi)(^|[^\n]{0,200}?)((Return-Path|Received|Delivered-To|Message-ID|MIME-Version|Date|From|To|Subject|Content-Type): )", bruto[:4096]):
            bruto = bruto[primera.start(2):] if primera.start(2) < 2048 and b"\n\n" not in bruto[:primera.start(2)].replace(b"\r", b"") else bruto
        m = email.message_from_bytes(bruto, policy=email.policy.compat32)
        cuerpos = []
        for parte in m.walk():
            if any(isinstance(x, (email.errors.CloseBoundaryNotFoundDefect, email.errors.StartBoundaryNotFoundDefect, email.errors.InvalidMultipartContentTransferEncodingDefect, email.errors.NoBoundaryInMultipartDefect)) for x in parte.defects):
                p.falla("El correo está cortado o mal hecho: puede faltar un adjunto")
            if parte.is_multipart() and parte.get_content_type() != "message/rfc822":
                continue
            carga = parte.get_payload(decode=True)
            if "uu" in str(parte.get("Content-Transfer-Encoding", "")).lower():
                carga = _uu(str(parte.get_payload()).encode("latin-1", "replace"))
            if parte.get_content_type() == "message/rfc822":
                interior = parte.get_payload()
                carga = b"\n".join(x.as_bytes() for x in interior) if isinstance(interior, list) else carga
            if not carga:
                continue
            nombre = parte.get_filename()
            try:
                nombre = str(email.header.make_header(email.header.decode_header(nombre))) if nombre else ""
            except (LookupError, UnicodeError, email.errors.HeaderParseError):
                pass
            if not nombre and parte.get_content_maintype() == "text":
                cuerpos.append(carga)
                nombre = "mensaje.html" if parte.get_content_subtype() == "html" else "mensaje.txt"
            # Contraseñas escritas en el propio correo: el truco habitual para que el antivirus no abra el adjunto.
            t.guardar(p, nombre or "adjunto", [carga])
            for uu in re.finditer(rb"(?m)^begin [0-7]{3,4} (.+?)\r?\n(.*?)^end", carga, re.S | re.M):
                t.guardar(p, uu.group(1).decode("latin-1"), [_uu(uu.group(2))])
            if carga.lstrip()[:45].startswith(b"(This file must be converted with BinHex"):
                _binhex(t, p, carga)
        t.anota_claves(p, b"\n".join(cuerpos))


def _uu(texto: bytes) -> bytes:
    import binascii
    salida = bytearray()
    for linea in texto.splitlines():
        if linea.strip() in (b"`", b"end"):
            break
        if not linea.strip() or linea.startswith(b"begin "):
            continue
        try:
            salida += binascii.a2b_uu(linea)
        except binascii.Error:
            n = (((linea[0] - 32) & 63) * 4 + 5) // 3
            try:
                salida += binascii.a2b_uu(linea[:n])
            except binascii.Error:
                break
    return bytes(salida)


ALFABETO_HQX = b"!\"#$%&'()*+,-012345689@ABCDEFGHIJKLMNPQRSTUVXYZ[`abcdefhijklmpqr"


def _binhex(t, p: Pieza, datos: bytes) -> None:
    m = re.search(rb":\s*([^:]+):", datos)
    if not m:
        return
    bits = n = 0
    crudo = bytearray()
    for c in m.group(1):
        v = ALFABETO_HQX.find(c)
        if v < 0:
            continue
        bits, n = bits << 6 | v, n + 6
        if n >= 8:
            n -= 8
            crudo.append(bits >> n & 255)
            bits &= (1 << n) - 1
    plano, i = bytearray(), 0
    while i < len(crudo):
        if crudo[i] == 0x90 and i + 1 < len(crudo):
            veces = crudo[i + 1]
            plano += b"\x90" if veces == 0 else plano[-1:] * (veces - 1)
            i += 2
        else:
            plano.append(crudo[i])
            i += 1
    largo = plano[0] if plano else 0
    try:
        tam = struct.unpack_from(">I", plano, largo + 12)[0]
        t.guardar(p, plano[1:1 + largo].decode("mac_roman"), [bytes(plano[largo + 22:largo + 22 + tam])])
    except struct.error:
        p.falla("El BinHex está dañado")


def _onenote(t, p: Pieza, d) -> None:
    marca, i, n = bytes.fromhex("e716e3bd65261145a4c48d4d0b7a9eac"), 0, 0
    while (i := d.find(marca, i)) >= 0:
        tam = struct.unpack_from("<Q", d, i + 16)[0]
        datos = d[i + 36:i + 36 + min(tam, len(d))]
        n += 1
        tipo = tipo_de(datos[:65536], datos[-1024:], len(datos))
        if tipo not in ("png", "jpeg", "gif", "webp"):
            p.ve(NARANJA, "El cuaderno de OneNote lleva archivos incrustados")
        t.guardar(p, f"incrustado {n}.{tipo}", [datos])
        i += 36


def _tnef(t, p: Pieza, d) -> None:
    i, nombre, carga = 6, "", b""
    sano = True
    try:
        while i + 9 <= len(d):
            _nivel, atributo, tam = struct.unpack_from("<BII", d, i)
            datos = d[i + 9:i + 9 + tam]
            sano &= len(datos) == tam and (atributo != 0x0006800F or d[i + 9 + tam:i + 11 + tam] == struct.pack("<H", sum(datos) & 0xFFFF))
            if atributo == 0x00069005:  # un correo o un objeto entero metido como adjunto
                for marca in (b"\x78\x9f\x3e\x22", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
                    if (j := datos.find(marca)) >= 0:
                        t.guardar(p, "objeto adjunto", [datos[j:]])
            if atributo == 0x00069002 and carga:
                t.guardar(p, nombre or "adjunto", [carga])
                nombre, carga = "", b""
            elif atributo == 0x00018010:
                nombre = datos.split(b"\0", 1)[0].decode("latin-1")
            elif atributo == 0x0006800F:
                carga = datos
            i += 9 + tam + 2
    except struct.error:
        sano = False
    if not sano or len(d[i:].strip(b"\0\r\n")) > 2:
        p.falla("El adjunto winmail.dat está dañado: puede faltar algo")
    if carga:
        t.guardar(p, nombre or "adjunto", [carga])


def _asar(t, p: Pieza, d) -> None:
    """El paquete de las aplicaciones Electron."""
    try:
        tam, _, _, largo = struct.unpack_from("<IIII", d, 0)
        cabecera = struct.unpack_from("<I", d, 4)[0]
        indice = json.loads(d[16:16 + largo])
    except (struct.error, ValueError, RecursionError):
        p.falla("El paquete está dañado")
        return
    base, pendientes = 8 + cabecera, [("", indice)]
    while pendientes:
        ruta, nodo = pendientes.pop()
        for nombre, hijo in (nodo.get("files") or {}).items():
            if "files" in hijo:
                pendientes.append((ruta + nombre + "/", hijo))
            elif "offset" in hijo:
                i = base + int(hijo["offset"])
                t.guardar(p, ruta + nombre, _trozos(d, i, i + int(hijo.get("size", 0))))
            elif hijo.get("unpacked"):
                p.ve(NOTA, "Parte de la aplicación va fuera del paquete")


# ── Textos ────────────────────────────────────────────────────────────────

PEGADAS = re.compile(rb"\n(\x1f\x8b\x08|BZh[1-9]1AY&SY|\xfd7zXZ\0|\x28\xb5\x2f\xfd|PK\x03\x04|7z\xbc\xaf\x27\x1c|\x5d\0\0[\x80\0]\0)")


def _tras_el_script(t, p: Pieza, d) -> None:
    """Instaladores .run y paquetes .phar: un script y, detrás, un comprimido."""
    fin = d.find(b"__HALT_COMPILER();")
    if fin >= 0 and _phar(t, p, d, fin + 18):
        return
    if m := PEGADAS.search(d):
        if hija := t.guardar(p, "pegado al script", _trozos(d, m.start() + 1, len(d))):
            hija.tallada = False
        return
    muestra = d[-65536:]
    if sum(b < 9 or b > 126 for b in muestra) > len(muestra) * 0.3:
        p.falla("Detrás del script lleva datos que no sé leer")


def _phar(t, p: Pieza, d, i: int) -> bool:
    try:
        while d[i:i + 1] in (b" ", b"?", b">", b"\r", b"\n") and i < len(d):
            i += 1
        _largo, cuantos, _version, _marcas, alias = struct.unpack_from("<IIHII", d, i)
        i += 18 + alias
        i += 4 + struct.unpack_from("<I", d, i)[0]
        if not 0 < cuantos < 100_000:
            return False
        fichas = []
        for _ in range(cuantos):
            n = struct.unpack_from("<I", d, i)[0]
            nombre = d[i + 4:i + 4 + n].decode("utf-8", "replace")
            real, _fecha, comprimido, _suma, marcas, extra = struct.unpack_from("<IIIIII", d, i + 4 + n)
            i += 28 + n + extra
            fichas.append((nombre, real, comprimido, marcas))
        for nombre, real, comprimido, marcas in fichas:
            motor = zlib.decompressobj(-15) if marcas & 0x1000 else bz2.BZ2Decompressor() if marcas & 0x2000 else None
            if not nombre.endswith("/"):
                hijo = t.guardar(p, nombre, _infla(motor, d, i, i + comprimido) if motor else _trozos(d, i, i + comprimido))
                if hijo and hijo.tam != real:
                    hijo.falla("Está dañado o incompleto dentro del paquete")
            i += comprimido
        return i <= len(d)
    except struct.error:
        return False


def _crx(t, p: Pieza, d) -> None:
    """Una extensión de Chrome: su firma, y detrás un ZIP."""
    version, a, b = struct.unpack_from("<III", d.ljust(16, b"\0") if isinstance(d, bytes) else d[:16].ljust(16, b"\0"), 4)
    i = 16 + a + b if version == 2 else 12 + a
    if d[i:i + 2] != b"PK":
        p.falla("La extensión está dañada: no se ha podido abrir")
        return
    t.guardar(p, "extension.zip", _trozos(d, i, len(d)))


def _texto(t, p: Pieza, d) -> None:
    if (d[:2] == b"#!" or d[:5] == b"<?php") and (d.find(b"\0") >= 0 or d.find(b"__HALT_COMPILER();") >= 0):
        _tras_el_script(t, p, d)
    if len(d) > 64 * TROZO:
        p.ve(NOTA, "Es un texto enorme: solo se han buscado archivos escondidos en los primeros 64 MB")
    datos = d[:64 * TROZO]
    if datos.lstrip()[:45].startswith(b"(This file must be converted with BinHex"):
        _binhex(t, p, datos)
    for n, (como, contenido, tipo) in enumerate(tallar.codificados(datos, p.tipo), 1):
        ejecutable = tipo in EJECUTABLES
        # Un archivo entero dentro de una página o de un script es la forma de colarlo sin que se vea.
        raro = ejecutable or p.tipo in ("html", "hta", "vbs", "batch", "powershell") and tipo in ("zip", "rar", "7z", "iso", "cab", "lnk")
        p.ve(NARANJA if raro else NOTA, f"Lleva {'un programa' if ejecutable else 'un archivo (' + tipo + ')'} escrito en {como}", "codificado")
        if hijo := t.guardar(p, f"en {como} {n}.{tipo}", [contenido]):
            hijo.tipo = tipo


ABRIDORES = {"activemime": _activemime, "zip": _zip, "tar": _tar, "flujo": _flujo, "orden": _orden, "7z": _con_siete, "ole": _ole, "pdf": _pdf, "rtf": _rtf,
             "correo": _correo, "onenote": _onenote, "tnef": _tnef, "asar": _asar, "crx": _crx}
