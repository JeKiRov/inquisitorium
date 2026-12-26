"""El guion de los instaladores. 7-Zip e innoextract sacan los archivos, pero no las órdenes que se ejecutan al instalar."""
from __future__ import annotations

import lzma
import struct
import zlib

TOPE = 128 << 20


def _lzma(datos: bytes, tope: int = TOPE) -> bytes:
    """LZMA sin cabecera de tamaño: 5 bytes de ajustes y el flujo."""
    if len(datos) < 6 or datos[0] >= 225:
        return b""
    b, resto = datos[0] % 9, datos[0] // 9
    filtro = {"id": lzma.FILTER_LZMA1, "dict_size": max(4096, min(struct.unpack("<I", datos[1:5])[0], 1 << 28)), "lc": b, "lp": resto % 5, "pb": resto // 5}
    try:
        return lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[filtro]).decompress(datos[5:], tope)
    except (lzma.LZMAError, ValueError):
        return b""


def _deflate(datos: bytes, tope: int = TOPE) -> bytes:
    try:
        return zlib.decompressobj(-15).decompress(datos, tope)
    except zlib.error:
        return b""


def nsis(d) -> bytes:
    """La cabecera de NSIS: las órdenes del guion y todos sus textos."""
    i = d.find(b"\xef\xbe\xad\xdeNullsoftInst")
    if i < 0 or len(d) < i + 32:
        return b""
    largo, i = struct.unpack_from("<I", d, i + 16)[0], i + 24
    if not 0 < largo < TOPE:
        return b""
    marca = struct.unpack_from("<I", d, i)[0]
    if marca == largo:  # sin comprimir
        return bytes(d[i + 4:i + 4 + largo])
    formas = [(bytes(d[i:i + max(largo, 1 << 20)]), 4)]  # todo en un solo bloque
    if marca & 0x80000000 and 0 < (marca & 0x7FFFFFFF) < len(d) - i:  # o cada archivo por separado
        formas.append((bytes(d[i + 4:i + 4 + (marca & 0x7FFFFFFF)]), 0))
    for trozo, salto in formas:
        pruebas = [_lzma(trozo[j:], largo + salto) for j in (0, 1) if trozo[j + 1:j + 3] == b"\0\0"]  # puede llevar un byte de filtro delante
        for r in (*pruebas, _deflate(trozo, largo + salto)):
            if len(r) >= largo + salto and (not salto or struct.unpack_from("<I", r)[0] == largo):
                return r[salto:salto + largo]
    return b""


def _bloque_inno(d, i: int) -> tuple[bytes, int] | None:
    """Un bloque: suma, tamaño, si va comprimido y trozos de 4 KB con su propia suma."""
    for forma in ("<IIB", "<IQB"):
        ancho = struct.calcsize(forma)
        if len(d) < i + ancho:
            continue
        suma, tam, comprimido = struct.unpack_from(forma, d, i)
        if comprimido > 1 or not 0 < tam <= len(d) - i or zlib.crc32(d[i + 4:i + ancho]) != suma:
            continue
        junto, j, fin = bytearray(), i + ancho, i + ancho + tam
        while j + 4 < fin:
            trozo = d[j + 4:min(j + 4 + 4096, fin)]
            if zlib.crc32(trozo) != struct.unpack_from("<I", d, j)[0]:
                return None
            junto += trozo
            j += 4 + len(trozo)
        return (_lzma(bytes(junto)) if comprimido else bytes(junto)), fin
    return None


def inno(d) -> bytes:
    """Las dos partes de la cabecera de Inno Setup, con el programa Pascal que lleva dentro."""
    salida, i = b"", 0
    while (i := d.find(b"Inno Setup Setup Data (", i)) >= 0:
        for desde in range(i + 64, i + 192):  # las versiones nuevas meten antes los datos del cifrado
            if bloque := _bloque_inno(d, desde):
                salida += bloque[0]
                if segundo := _bloque_inno(d, bloque[1]):
                    salida += segundo[0]
                break
        i += 64
    return salida
