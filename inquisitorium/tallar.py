"""Busca archivos escondidos dentro de otros: pegados al final de una foto, en un recurso o en base64."""
from __future__ import annotations

import base64
import binascii
import re
import struct
import zlib

from .tipos import ACCESOS, CONTENEDORES, EJECUTABLES, SCRIPTS, tipo_de

INTERESA = set(CONTENEDORES) | EJECUTABLES | SCRIPTS | ACCESOS | {"html", "swf"}
METODOS_ZIP = {0, 1, 6, 8, 9, 12, 14, 93, 95, 98, 99}
MARCAS = re.compile(rb"PK\x03\x04|Rar!\x1a\x07[\x00\x01]|7z\xbc\xaf\x27\x1c|MSCF\x00\x00\x00\x00|MZ|\x7fELF[\x01\x02][\x01\x02]\x01"
                    rb"|\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1|hsqs|%PDF-1\.")
MAX_HALLAZGOS = 12


def cabecera_zip(d, i: int) -> bool:
    if len(d) < i + 31:
        return False
    version, _, metodo, *_, largo, _extra = struct.unpack_from("<HHHHHIIIHH", d, i + 4)
    nombre = bytes(d[i + 30:i + 30 + largo])
    return version & 255 <= 63 and metodo in METODOS_ZIP and 0 < largo < 1024 and len(nombre) == largo and min(nombre) >= 32


def _rar(c: bytes) -> bool:
    """Las siete letras de RAR aparecen también en programas que saben abrirlos: hay que comprobar la suma."""
    if c[6:7] == b"\0":
        largo = struct.unpack_from("<H", c, 12)[0] if len(c) > 14 else 0
        return 13 <= largo < 1000 and c[9] == 0x73 and zlib.crc32(c[9:7 + largo]) & 0xFFFF == struct.unpack_from("<H", c, 7)[0]
    largo, j = 0, 12
    for n in range(3):
        if j >= len(c):
            return False
        largo |= (c[j] & 127) << 7 * n
        j += 1
        if c[j - 1] < 128:
            break
    return 0 < largo < 900 and zlib.crc32(c[12:j + largo]) == struct.unpack_from("<I", c, 8)[0]


def _vale(d, i: int, marca: bytes) -> str:
    if marca[:2] == b"PK":
        return "zip" if cabecera_zip(d, i) else ""
    if marca[:4] == b"Rar!":
        return "rar" if _rar(bytes(d[i:i + 1024])) else ""
    if marca[:2] == b"7z":
        return "7z" if len(d) > i + 32 and zlib.crc32(bytes(d[i + 12:i + 32])) == struct.unpack_from("<I", d, i + 8)[0] else ""
    if marca[:4] == b"MSCF":
        return "cab" if len(d) > i + 36 and 36 < struct.unpack_from("<I", d, i + 8)[0] <= len(d) - i and d[i + 25] == 1 else ""
    if marca == b"MZ":
        if len(d) < i + 64:
            return ""
        salto = struct.unpack_from("<I", d, i + 60)[0]
        return "pe" if 64 <= salto < 4096 and bytes(d[i + salto:i + salto + 4]) == b"PE\0\0" else ""
    if marca[:4] == b"\x7fELF":
        return "elf" if len(d) > i + 20 and struct.unpack_from("<H", d, i + 16)[0] in (2, 3) and struct.unpack_from("<H", d, i + 18)[0] in (3, 8, 40, 62, 183, 243) else ""
    if marca[:4] == b"\xd0\xcf\x11\xe0":
        return "ole" if len(d) > i + 512 and bytes(d[i + 28:i + 30]) == b"\xfe\xff" and struct.unpack_from("<H", d, i + 30)[0] in (9, 12) else ""
    if marca[:4] == b"hsqs":
        return "squashfs" if len(d) > i + 96 and struct.unpack_from("<HH", d, i + 28) == (4, 0) else ""
    return "pdf"


def escondidos(d, tipo: str, desde: int = 1) -> list[tuple[int, str]]:
    """[(posición, tipo)] de archivos completos dentro de `d` (bytes o mmap)."""
    hallados: list[tuple[int, str]] = []
    vistos: dict[str, int] = {}
    for m in MARCAS.finditer(d, desde):
        t = _vale(d, m.start(), m.group())
        if not t or t == "pdf" and tipo in EJECUTABLES:
            continue
        # Del zip solo hace falta el principio: desde ahí se lee entero.
        if t == "zip" and vistos.get("zip"):
            continue
        vistos[t] = vistos.get(t, 0) + 1
        if vistos[t] <= MAX_HALLAZGOS:
            hallados.append((m.start(), t))
    return hallados


BASE64 = re.compile(rb"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/]{40,}(?:\r?\n[ \t]*[A-Za-z0-9+/]{20,})*(?:\r?\n[ \t]*[A-Za-z0-9+/]+)?={0,2}")
PEGADO = re.compile(rb"[\"']\s*[+&,]\s*_?\s*[\"']")  # "abc" + "def"
HEXA = re.compile(rb"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}[ \t\r\n]*){120,}")
ORDEN_CODIFICADA = re.compile(rb"-e(?:n|nc|nco\w*|c)?\s+[\"']?([A-Za-z0-9+/]{16,}={0,2})", re.I)


def codificados(d: bytes, tipo: str) -> list[tuple[str, bytes, str]]:
    """[(cómo, contenido, tipo)] de lo que va en base64 o hexadecimal dentro de un texto."""
    salida = []
    plano = d
    if d[:2] in (b"\xff\xfe", b"\xfe\xff") or d[1:80:2].count(0) > 30:
        plano = d.replace(b"\0", b"")
    for m in ORDEN_CODIFICADA.finditer(plano):
        crudo = _b64(m.group(1))
        if crudo and crudo[1:60:2].count(0) > len(crudo[1:60:2]) * 0.6:
            salida.append(("orden de PowerShell en base64", crudo.decode("utf-16-le", "replace").encode(), "powershell"))
    if tipo in SCRIPTS or tipo == "html":
        plano = PEGADO.sub(b"", plano)
    for patron, abrir, como in ((BASE64, _b64, "base64"), (HEXA, _hexa, "hexadecimal")):
        for n, m in enumerate(patron.finditer(plano)):
            if n > 5000:
                break
            if len(m.group(0)) < 120:
                continue
            crudo = abrir(m.group(0))
            if len(crudo) < 88:
                continue
            for listo, extra in ((crudo, ""), (_infla(crudo), " y comprimido")):
                if not listo:
                    continue
                t = tipo_de(listo[:65536], listo[-1024:], len(listo))
                if t == "datos" and patron is HEXA and (donde := escondidos(listo[:4_000_000], "datos")):
                    listo, t = listo[donde[0][0]:], donde[0][1]
                if t in INTERESA and t not in ("correo", "cpio", "arj", "compress", "lzh"):
                    salida.append((como + extra, listo, t))
                    break
    return salida


def _b64(texto: bytes) -> bytes:
    limpio = re.sub(rb"[^A-Za-z0-9+/]", b"", texto)
    try:
        return base64.b64decode(limpio + b"=" * (-len(limpio) % 4))
    except (binascii.Error, ValueError):
        return b""


def _hexa(texto: bytes) -> bytes:
    limpio = re.sub(rb"[^0-9A-Fa-f]", b"", texto)
    return bytes.fromhex(limpio[:len(limpio) // 2 * 2].decode())


def _infla(d: bytes) -> bytes:
    if d[:2] == b"\x1f\x8b" or d[:1] == b"\x78":
        try:
            return zlib.decompressobj(47).decompress(d, 64 * 1024 * 1024)
        except zlib.error:
            return b""
    return b""
