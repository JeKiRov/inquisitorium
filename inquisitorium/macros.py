"""Macros de Office: el código va comprimido (MS-OVBA 2.4.1) y se saca sin abrir Office."""
from __future__ import annotations


def descomprime_vba(datos: bytes) -> bytes:
    """El módulo empieza con código compilado; el fuente comprimido va después. Se busca por su cabecera."""
    mejor = b""
    i = -1
    while (i := datos.find(b"\x01", i + 1)) >= 0:
        if i + 3 > len(datos) or datos[i + 2] >> 4 & 7 != 3:
            continue
        # Todo módulo empieza por «Attribut»: el primer trozo lleva esas letras tal cual.
        if datos[i + 3:i + 4] != b"\x00" or datos[i + 4:i + 12] != b"Attribut":
            continue
        fuente = _contenedor(datos, i)
        if len(fuente) > len(mejor):
            mejor = fuente
    return mejor


def _contenedor(d: bytes, i: int) -> bytes:
    salida = bytearray()
    i += 1
    while i + 2 <= len(d):
        cabecera = int.from_bytes(d[i:i + 2], "little")
        tam, comprimido = (cabecera & 0x0FFF) + 3, cabecera >> 15
        if cabecera >> 12 & 7 != 3:
            break
        fin, i = min(i + tam, len(d)), i + 2
        if not comprimido:
            salida += d[i:fin]
            i = fin
            continue
        base = len(salida)
        while i < fin:
            marcas = d[i]
            i += 1
            for bit in range(8):
                if i >= fin:
                    break
                if marcas >> bit & 1:
                    if i + 2 > len(d):
                        return bytes(salida)
                    copia = int.from_bytes(d[i:i + 2], "little")
                    i += 2
                    lleva = len(salida) - base
                    bits = max(4, (lleva - 1).bit_length()) if lleva > 1 else 4
                    largo = (copia & (0xFFFF >> bits)) + 3
                    atras = (copia >> (16 - bits)) + 1
                    for _ in range(largo):
                        if atras > len(salida):
                            return bytes(salida)
                        salida.append(salida[-atras])
                else:
                    salida.append(d[i])
                    i += 1
    return bytes(salida)
