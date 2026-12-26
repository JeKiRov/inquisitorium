"""Muestras inofensivas hechas al vuelo. Nada de virus de verdad: solo las formas que tienen.

Los textos van partidos para que tu antivirus no confunda estas pruebas con un ataque.
"""
import base64
import io
import struct
import sys
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from inquisitorium import mirar  # noqa: E402
from inquisitorium.explorar import Taller  # noqa: E402
from inquisitorium.modelo import NARANJA, ROJO, Limites  # noqa: E402

PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAAC0lEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==")
WEB = "http://" + "example.com/a"
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def programa(relleno: bytes = b"") -> bytes:
    """Un ejecutable de Windows vacío: cabeceras correctas y ni una instrucción útil."""
    dos = b"MZ" + b"\0" * 58 + struct.pack("<I", 64)
    pe = b"PE\0\0" + struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, 224, 0x102)
    opcional = struct.pack("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", 0x10B, 1, 0, 512, 0, 0, 0x1000, 0x1000, 0x2000, 0x400000, 0x1000, 512, 4, 0, 0, 0, 4, 0, 0, 0x2000, 512, 0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16) + b"\0" * 128
    seccion = b".text\0\0\0" + struct.pack("<IIIIIIHHI", 512, 0x1000, 512, 512, 0, 0, 0, 0, 0x60000020)
    return (dos + pe + opcional + seccion).ljust(512, b"\0") + b"\xc3".ljust(512, b"\0") + relleno


def zip_de(archivos: dict, **ajustes) -> bytes:
    b = io.BytesIO()
    with warnings.catch_warnings(), zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        warnings.simplefilter("ignore")
        for nombre, datos in archivos.items():
            z.writestr(nombre, datos)
    return b.getvalue()


class Caso(unittest.TestCase):
    def mira(self, nombre: str, datos: bytes | str, claves=(), limites=None):
        """Abre y mira sin motores ni celda. Devuelve todas las piezas."""
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        entrada, dentro = Path(d.name, "entrada"), Path(d.name, "piezas")
        entrada.mkdir()
        dentro.mkdir()
        (entrada / "x").write_bytes(datos.encode() if isinstance(datos, str) else datos)
        t = Taller(dentro, limites or Limites(), list(claves))
        t.meter(entrada / "x", nombre)
        t.recorrer()
        macros = {}
        for p in t.piezas:
            if p.repetida is None and p.sha256:
                contenido = p.ruta.read_bytes()[:16 << 20]
                mirar.mirar(p, contenido, p.ruta)
                if p.nombre.startswith("macro "):
                    macros.setdefault(p.padre, []).append(contenido.decode("utf-8", "replace"))
        for padre, codigo in macros.items():
            mirar.macros(t.piezas[padre], "\n".join(codigo))
        mirar.contexto(t.piezas)
        self.taller = t
        return t.piezas

    def nivel(self, piezas) -> int:
        return max((s.nivel for p in piezas for s in p.senales), default=0)

    def roja(self, nombre, datos):
        piezas = self.mira(nombre, datos)
        self.assertEqual(self.nivel(piezas), ROJO, [(p.nombre, p.tipo, p.senales) for p in piezas])

    def limpia(self, nombre, datos):
        piezas = self.mira(nombre, datos)
        self.assertLess(self.nivel(piezas), NARANJA, [(p.nombre, p.tipo, p.senales) for p in piezas])
        self.assertFalse([p.fallos for p in piezas if p.fallos])

    def no_verde(self, piezas):
        self.assertTrue(self.nivel(piezas) >= NARANJA or any(p.fallos for p in piezas) or self.taller.parado, [(p.nombre, p.tipo) for p in piezas])

    def sale(self, piezas, datos: bytes):
        """Lo escondido tiene que haber salido entero, byte a byte."""
        self.assertIn(datos, [p.ruta.read_bytes() for p in piezas if p.padre is not None and p.ruta.exists()])
