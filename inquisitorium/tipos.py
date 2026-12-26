"""Qué es de verdad un archivo. Se mira el contenido; el nombre solo sirve para desempatar textos."""
from __future__ import annotations

import math
import re
import struct
from collections import Counter

# Se abren y se mira dentro. El valor es quién sabe abrirlos (ver abrir.py).
CONTENEDORES = {
    "zip": "zip", "tar": "tar", "gzip": "flujo", "bzip2": "flujo", "xz": "flujo", "lzma": "7z", "zstd": "orden", "lz4": "orden",
    "lzip": "orden", "7z": "7z", "rar": "7z", "cab": "7z", "arj": "7z", "lzh": "7z", "iso": "7z", "udf": "7z", "wim": "7z",
    "rpm": "7z", "ar": "7z", "cpio": "7z", "chm": "7z", "dmg": "7z", "squashfs": "7z", "cramfs": "7z", "vhd": "7z", "vhdx": "7z",
    "vmdk": "7z", "qcow": "7z", "vdi": "7z", "xar": "7z", "compress": "7z", "mslz": "7z", "disco": "7z", "partido": "7z", "asar": "asar",
    "ole": "ole", "pdf": "pdf", "rtf": "rtf", "correo": "correo", "onenote": "onenote", "tnef": "tnef", "activemime": "activemime", "crx": "crx",
}
EJECUTABLES = {"pe", "elf", "macho", "dex", "java", "msdos", "sis"}
SCRIPTS = {"powershell", "batch", "vbs", "javascript", "hta", "shell", "python", "wsf", "php", "perl", "ruby", "autoit", "reg", "inf"}
ACCESOS = {"lnk", "url", "desktop"}

FIRMAS = [
    (0, b"PK\x03\x04", "zip"), (0, b"PK\x05\x06", "zip"), (0, b"PK\x07\x08", "zip"), (0, b"PK00PK", "zip"), (0, b"Cr24", "crx"),
    (0, b"7z\xbc\xaf\x27\x1c", "7z"), (0, b"Rar!\x1a\x07", "rar"), (0, b"\x1f\x8b\x08", "gzip"), (0, b"BZh", "bzip2"),
    (0, b"\xfd7zXZ\x00", "xz"), (0, b"\x28\xb5\x2f\xfd", "zstd"), (0, b"\x04\x22\x4d\x18", "lz4"), (0, b"LZIP", "lzip"),
    (0, b"MSCF\x00\x00\x00\x00", "cab"), (0, b"`\xea", "arj"), (0, b"MSWIM\x00\x00\x00", "wim"), (0, b"\xed\xab\xee\xdb", "rpm"),
    (0, b"!<arch>\n", "ar"), (0, b"070707", "cpio"), (0, b"070701", "cpio"), (0, b"070702", "cpio"), (0, b"\xc7\x71", "cpio"), (0, b"\x71\xc7", "cpio"),
    (0, b"ITSF\x03\x00\x00\x00", "chm"), (0, b"hsqs", "squashfs"), (0, b"sqsh", "squashfs"), (16, b"Compressed ROMFS", "cramfs"),
    (0, b"vhdxfile", "vhdx"), (0, b"conectix", "vhd"), (0, b"KDMV", "vmdk"), (0, b"QFI\xfb", "qcow"), (64, b"\x7f\x10\xda\xbe", "vdi"),
    (0, b"xar!", "xar"), (0, b"\x1f\x9d", "compress"), (0, b"SZDD\x88\xf0\x27\x33", "mslz"),
    (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"), (0, b"{\\rt", "rtf"), (0, b"ActiveMime", "activemime"), (0, b"\x78\x9f\x3e\x22", "tnef"),
    (0, b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d\xae\xb1\x53\x78\xd0\x29\x96\xd3", "onenote"),
    (0, b"\x7fELF", "elf"), (0, b"dex\n", "dex"), (0, b"\x19\x04\x00\x10", "sis"),
    (0, b"\xfe\xed\xfa\xce", "macho"), (0, b"\xfe\xed\xfa\xcf", "macho"), (0, b"\xce\xfa\xed\xfe", "macho"), (0, b"\xcf\xfa\xed\xfe", "macho"),
    (0, b"\x4c\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46", "lnk"),
    (257, b"ustar", "tar"), (32769, b"CD001", "iso"), (32769, b"BEA01", "udf"), (1080, b"\x53\xef", "disco"), (1024, b"H+\0\x04", "disco"), (1024, b"HX\0\x05", "disco"), (32, b"NXSB", "disco"),
    (0, b"\x89PNG\r\n\x1a\n", "png"), (0, b"\xff\xd8\xff", "jpeg"), (0, b"GIF87a", "gif"), (0, b"GIF89a", "gif"), (0, b"BM", "bmp"),
    (0, b"II*\x00", "tiff"), (0, b"MM\x00*", "tiff"), (0, b"\x00\x00\x01\x00", "ico"), (0, b"8BPS", "psd"), (4, b"ftyp", "mp4"),
    (0, b"ID3", "mp3"), (0, b"\xff\xfb", "mp3"), (0, b"OggS", "ogg"), (0, b"fLaC", "flac"), (0, b"\x1aE\xdf\xa3", "mkv"),
    (0, b"wOFF", "fuente"), (0, b"wOF2", "fuente"), (0, b"OTTO", "fuente"), (0, b"\x00\x01\x00\x00\x00", "fuente"), (0, b"ttcf", "fuente"), (0, b"\x03\0\x08\0", "axml"), (0, b"\x80\x01", "fuente"), (0, b"%!PS-AdobeFont", "fuente"),
    (0, b"SQLite format 3\x00", "sqlite"), (0, b"\x00asm", "wasm"), (0, b"FWS", "swf"), (0, b"CWS", "swf"), (0, b"ZWS", "swf"),
    (0, b"%!PS", "postscript"), (0, b"\xde\x12\x04\x95", "gettext"), (0, b"\x95\x04\x12\xde", "gettext"),
    (0, b"-----BEGIN PGP MESSAGE", "cifrado"), (0, b"Salted__", "cifrado"), (0, b"LUKS\xba\xbe", "cifrado"), (0, b"age-encryption.org/", "cifrado"),
]
POR_EXTENSION = {
    "ps1": "powershell", "psm1": "powershell", "psd1": "powershell", "bat": "batch", "cmd": "batch", "vbs": "vbs", "vbe": "vbs", "vba": "vbs", "bas": "vbs",
    "js": "javascript", "mjs": "javascript", "cjs": "javascript", "jse": "javascript", "hta": "hta", "wsf": "wsf", "sct": "wsf", "sh": "shell", "bash": "shell",
    "py": "python", "pyw": "python", "php": "php", "pl": "perl", "rb": "ruby", "au3": "autoit", "reg": "reg", "inf": "inf", "url": "url", "desktop": "desktop",
    "eml": "correo", "mbox": "correo", "mht": "correo", "mhtml": "correo", "html": "html", "htm": "html", "xhtml": "html", "svg": "html", "xml": "xml",
}


def entropia(datos: bytes) -> float:
    if not datos:
        return 0.0
    n = len(datos)
    return -sum(c / n * math.log2(c / n) for c in Counter(datos).values())


def extension(nombre: str) -> str:
    base = nombre.replace("\\", "/").rsplit("/", 1)[-1].rstrip(" .")
    return base.rsplit(".", 1)[-1].lower() if "." in base else ""


def es_pe(datos: bytes, inicio: int = 0) -> bool:
    if datos[inicio:inicio + 2] != b"MZ" or len(datos) < inicio + 64:
        return False
    salto = struct.unpack_from("<I", datos, inicio + 60)[0]
    return 0 < salto < 0x100000 and datos[inicio + salto:inicio + salto + 4] == b"PE\0\0"


def utf16_sin_marca(d: bytes) -> bool:
    pares, nones = d[0:80:2], d[1:80:2]
    return len(d) > 8 and nones.count(0) > len(nones) * 0.8 and all(b in (9, 10, 13) or 32 <= b < 127 for b in pares)


def a_texto(datos: bytes) -> str:
    if datos[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return datos.decode("utf-16", "replace")
    if datos[:3] == b"\xef\xbb\xbf":
        return datos[3:].decode("utf-8", "replace")
    if utf16_sin_marca(datos):
        return datos.decode("utf-16-le", "replace")
    return datos.decode("utf-8", "replace")


def es_texto(cabeza: bytes, margen: float = 0.005) -> bool:
    if not cabeza:
        return False
    if cabeza[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return True
    muestra = cabeza[:4096]
    if utf16_sin_marca(muestra):
        return True
    raros = sum(b < 9 or 13 < b < 32 and b != 27 for b in muestra)
    return raros <= len(muestra) * margen


def _es_ext(d: bytes) -> bool:
    """El principio de un disco Linux. La marca son solo dos letras, así que se miran más campos."""
    if len(d) < 1104:
        return False
    nodos, bloques = struct.unpack_from("<II", d, 1024)
    bloque, estado, version = struct.unpack_from("<I", d, 1048)[0], struct.unpack_from("<H", d, 1082)[0], struct.unpack_from("<I", d, 1100)[0]
    return nodos > 0 and bloques > 0 and bloque <= 6 and estado <= 7 and version <= 1


def _particiones(d: bytes, tam: int) -> bool:
    """La tabla de un disco antiguo (MBR): cuatro huecos, y al menos uno con sentido."""
    huecos = [struct.unpack_from("<B3xB3xII", d, 446 + 16 * i) for i in range(4)]
    return all(activo in (0, 0x80) for activo, *_ in huecos) and any(tipo and tramo and 0 < inicio * 512 < tam for _, tipo, inicio, tramo in huecos)


def tipo_de(cabeza: bytes, cola: bytes, tam: int, nombre: str = "") -> str:
    """`cabeza` son los primeros 64 KB y `cola` los últimos 1 KB."""
    if tam == 0:
        return "vacio"
    if cabeza[:2] == b"MZ":
        return "pe" if es_pe(cabeza) or len(cabeza) >= 65536 and struct.unpack_from("<I", cabeza, 60)[0] > 65500 else "msdos"
    if cabeza[:4] == b"\xca\xfe\xba\xbe":
        return "java" if len(cabeza) > 8 and struct.unpack_from(">H", cabeza, 6)[0] >= 45 else "macho"
    if cabeza[:4] == b"RIFF":
        return {b"WEBP": "webp", b"WAVE": "wav", b"AVI ": "avi", b"ACON": "ico"}.get(cabeza[8:12], "riff")
    if len(cabeza) > 7 and cabeza[2:5] == b"-lh" and cabeza[6:7] == b"-":
        return "lzh"
    if cabeza[:4] == b"\x04\x00\x00\x00" and cabeza[16:18] == b'{"':
        return "asar"
    if cola[-512:-508] == b"koly":  # un DMG empieza como lo que lleve dentro
        return "dmg"
    for lugar, firma, tipo in FIRMAS:
        if cabeza[lugar:lugar + len(firma)] == firma:
            if tipo == "bmp" and (tam < 26 or struct.unpack_from("<I", cabeza, 14)[0] not in (12, 40, 52, 56, 64, 108, 124)):
                continue
            if tipo == "bzip2" and not (cabeza[3:4].isdigit() and cabeza[4:10] == b"\x31\x41\x59\x26\x53\x59"):
                continue
            if tipo == "ico" and not 0 < struct.unpack_from("<H", cabeza + b"\0\0\0\0\0\0", 4)[0] < 200:
                continue
            if tipo == "arj" and (len(cabeza) < 10 or not 0 < struct.unpack_from("<H", cabeza, 2)[0] <= 2600):
                continue
            if lugar == 1080 and not _es_ext(cabeza):
                continue
            return tipo
    if b"%PDF-" in cabeza[:1024] and (cabeza[:5] == b"%PDF-" or extension(nombre) == "pdf" or b" obj" in cabeza and not nombre.endswith((".py", ".js", ".html", ".md", ".txt", ".xml", ".json"))):
        return "pdf"
    if b"conectix" in cola[-512:-504]:
        return "vhd"
    if cabeza[510:512] == b"\x55\xaa" and tam >= 65536 and (cabeza[54:57] == b"FAT" or cabeza[82:85] == b"FAT" or cabeza[3:7] == b"NTFS" or cabeza[512:520] == b"EFI PART" or _particiones(cabeza, tam)):
        return "disco"
    if tam >= 512 and _tar_viejo(cabeza):
        return "tar"
    if cabeza[:2] == b"#!" or cabeza[:5] == b"<?php":  # un script puede llevar un comprimido pegado detrás
        return tipo_de_texto(cabeza[:4096].decode("latin-1"), nombre)
    # Un navegador abre igual una página con basura delante: si el nombre dice que es texto, se perdona más.
    if not es_texto(cabeza, 0.2 if extension(nombre) in POR_EXTENSION else 0.005):
        return "datos"
    return tipo_de_texto(a_texto(cabeza), nombre)


def _tar_viejo(cabeza: bytes) -> bool:
    """tar anterior a POSIX, sin la marca «ustar»: se reconoce por la suma de control."""
    campo = cabeza[148:156].strip(b" \0")
    if not campo or not re.fullmatch(rb"[0-7]{1,7}", campo) or not cabeza[:1].strip(b"\0"):
        return False
    return int(campo, 8) == sum(cabeza[:148]) + 256 + sum(cabeza[156:512])


CORREO = re.compile(r"^(Return-Path:|Received:|Delivered-To:|Message-ID:|MIME-Version:|Date:|From:|To:|Subject:|X-[\w-]+:)", re.I | re.M)


def tipo_de_texto(texto: str, nombre: str) -> str:
    ext = extension(nombre)
    inicio = texto.lstrip("\ufeff \t\r\n")[:3000]
    bajo = inicio.lower()
    if bajo.startswith("#!"):
        linea = bajo.split("\n", 1)[0]
        for clave, tipo in (("python", "python"), ("perl", "perl"), ("ruby", "ruby"), ("php", "php"), ("node", "javascript"), ("pwsh", "powershell"), ("sh", "shell")):
            if clave in linea:
                return tipo
    if "<hta:application" in bajo:
        return "hta"
    if "<?php" in bajo:
        return "php"
    if bajo.startswith("[internetshortcut]"):
        return "url"
    if bajo.startswith("[desktop entry]"):
        return "desktop"
    if bajo.startswith(("windows registry editor", "regedit4")):
        return "reg"
    if ext in POR_EXTENSION:
        return POR_EXTENSION[ext]
    if bajo.startswith(("<!doctype html", "<html", "<script", "<svg")):
        return "html"
    if re.match(r"From \S+.*\d{4}\s*\n", inicio) or len(CORREO.findall(inicio.split("\n\n", 1)[0].replace("\r", ""))) >= 3:
        return "correo"
    if bajo.startswith("<?xml"):
        return "xml"
    if ext in ("", "txt", "log", "dat", "tmp"):
        # Un script con el nombre cambiado: hace falta que lo parezca bastante.
        if bajo.startswith("@echo off") or re.search(r"^(set\s+\w+=|start\s+/b|powershell(\.exe)?\s+-)", bajo, re.M):
            return "batch"
        if len(re.findall(r"\b(new-object|invoke-\w+|\$env:|start-process|get-\w+\s|-executionpolicy)", bajo)) >= 2:
            return "powershell"
        if len(re.findall(r"\b(createobject|wscript\.|end sub|end function|on error resume next|dim \w+)", bajo)) >= 2:
            return "vbs"
    return "texto"
