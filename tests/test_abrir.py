"""Que lo abre todo, y que cuando no puede lo dice."""
import base64
import bz2
import gzip
import io
import lzma
import shutil
import struct
import subprocess
import tarfile
import tempfile
import unittest
import zlib
from pathlib import Path

from base import PNG, Caso, programa, zip_de
from inquisitorium.modelo import NARANJA, Limites

EXE = programa()


def con(programa_externo):
    return unittest.skipUnless(shutil.which(programa_externo), f"falta {programa_externo}")


def tar_de(nombre: str, datos: bytes, modo: str = "w") -> bytes:
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode=modo) as t:
        i = tarfile.TarInfo(nombre)
        i.size = len(datos)
        t.addfile(i, io.BytesIO(datos))
    return b.getvalue()


class Formatos(Caso):
    def fuera(self, orden, salida: str) -> bytes:
        """Crea un comprimido con un programa externo."""
        with tempfile.TemporaryDirectory() as d:
            Path(d, "in").mkdir()
            Path(d, "in/carga.exe").write_bytes(EXE)
            Path(d, "in/nota.txt").write_text("hola\n")
            subprocess.run(orden, cwd=d, check=True, capture_output=True)
            return Path(d, salida).read_bytes()

    def test_los_de_python(self):
        for nombre, datos in {"a.zip": zip_de({"x/carga.exe": EXE}), "a.tar": tar_de("carga.exe", EXE), "a.tgz": tar_de("carga.exe", EXE, "w:gz"), "a.gz": gzip.compress(EXE),
                              "a.bz2": bz2.compress(EXE), "a.xz": lzma.compress(EXE), "dos.gz": gzip.compress(b"hola") + gzip.compress(EXE)}.items():
            with self.subTest(nombre):
                piezas = self.mira(nombre, datos)
                if nombre == "dos.gz":
                    self.assertIn(EXE, b"".join(p.ruta.read_bytes() for p in piezas[1:]))
                else:
                    self.sale(piezas, EXE)
                self.assertFalse([p.fallos for p in piezas if p.fallos])

    @con("7z")
    def test_los_de_7zip(self):
        for extra, salida in ((["-t7z"], "a.7z"), (["-twim"], "a.wim"), (["-tzip", "-mm=LZMA"], "lzma.zip"), (["-tzip", "-mm=BZip2"], "bz.zip"), (["-tzip", "-mm=Deflate64"], "d64.zip")):
            with self.subTest(salida):
                piezas = self.mira(salida, self.fuera(["7z", "a", *extra, salida, "./in/."], salida))
                self.sale(piezas, EXE)
                self.assertFalse([p.fallos for p in piezas if p.fallos])

    def test_los_de_otros_programas(self):
        for programa_externo, orden, salida in (("zstd", ["zstd", "-q", "in/carga.exe", "-o", "a.zst"], "a.zst"), ("lz4", ["lz4", "-q", "in/carga.exe", "a.lz4"], "a.lz4"),
                                                ("genisoimage", ["genisoimage", "-quiet", "-J", "-o", "a.iso", "in"], "a.iso"), ("mksquashfs", ["mksquashfs", "in", "a.sqsh", "-quiet", "-no-progress"], "a.sqsh")):
            if shutil.which(programa_externo):
                with self.subTest(salida):
                    self.sale(self.mira(salida, self.fuera(orden, salida)), EXE)

    def test_scripts_de_instalacion_de_un_deb(self):
        """7-Zip enseña solo los archivos de un .deb; el script que se ejecuta como root va en la otra mitad."""
        if not shutil.which("7z"):
            self.skipTest("falta 7z")
        def parte(nombre, datos):
            return f"{nombre:<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(datos):<10}`\n".encode() + datos + b"\n" * (len(datos) % 2)
        script = b"#!/bin/sh\necho instalando de mentira\n"
        paquete = b"!<arch>\n" + parte("debian-binary", b"2.0\n") + parte("control.tar.gz", tar_de("./postinst", script, "w:gz")) + parte("data.tar.gz", tar_de("./usr/bin/x", EXE, "w:gz"))
        piezas = self.mira("a.deb", paquete)
        self.sale(piezas, script)
        self.sale(piezas, EXE)

    def test_onenote_y_electron(self):
        import json
        relleno = b"\0" * (-len(EXE) % 8)
        cuaderno = bytes.fromhex("e4525c7b8cd8a74daeb15378d02996d3") + b"\0" * 1008 + bytes.fromhex("e716e3bd65261145a4c48d4d0b7a9eac") + struct.pack("<QIQ", len(EXE), 0, 0) + EXE + relleno
        self.sale(self.mira("nota.one", cuaderno), EXE)
        indice = json.dumps({"files": {"bin": {"files": {"carga.exe": {"size": len(EXE), "offset": "0"}}}}}).encode()
        n, hueco = len(indice), -len(indice) % 4
        self.sale(self.mira("app.asar", struct.pack("<IIII", 4, n + hueco + 8, n + hueco + 4, n) + indice + b"\0" * hueco + EXE), EXE)

    @con("7z")
    def test_partido_en_trozos(self):
        import random
        from inquisitorium.explorar import Taller
        from inquisitorium.modelo import Limites
        with tempfile.TemporaryDirectory() as d:
            Path(d, "p").mkdir()
            Path(d, "t").mkdir()
            Path(d, "carga.exe").write_bytes(EXE + random.Random(1).randbytes(30_000))
            subprocess.run(["7z", "a", "-v10k", "t/x.7z", "carga.exe"], cwd=d, check=True, capture_output=True)
            for quita, sale in ((None, True), ("x.7z.001", False), ("x.7z.002", False)):
                if quita:
                    Path(d, "t", quita).rename(Path(d, quita))
                Path(d, f"p{quita}").mkdir()
                t = Taller(Path(d, f"p{quita}"), Limites())
                t.meter(Path(d, "t"))
                t.recorrer()
                self.assertEqual(any(p.nombre == "carga.exe" for p in t.piezas), sale)
                self.assertEqual(any(p.fallos for p in t.piezas), not sale)
                if quita:
                    Path(d, quita).rename(Path(d, "t", quita))

    def test_script_con_un_comprimido_pegado(self):
        self.sale(self.mira("instalar.run", b"#!/bin/sh\necho hola\nexit 0\n" + tar_de("carga.exe", EXE, "w:gz")), EXE)

    def test_muñecas_rusas(self):
        datos = EXE
        for n in range(12):
            datos = zip_de({f"{n}.zip": datos}) if n % 2 else gzip.compress(tar_de(f"{n}.tar", datos))
        self.sale(self.mira("a.zip", datos), EXE)

    def test_correo_con_la_clave_escrita(self):
        if not shutil.which("7z"):
            self.skipTest("falta 7z")
        cifrado = self.fuera(["7z", "a", "-tzip", "-mem=AES256", "-pCobro2026", "a.zip", "./in/."], "a.zip")
        self.assertTrue(any("cifrado" in f for p in self.mira("a.zip", cifrado) for f in p.fallos))
        self.sale(self.mira("a.zip", cifrado, claves=["Cobro2026"]), EXE)
        correo = (b"From: a@example.com\nTo: b@example.com\nSubject: Factura\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=X\n\n--X\nContent-Type: text/plain; charset=utf-8\n\n"
                  + "La contraseña es: Cobro2026.\n".encode() + b"--X\nContent-Type: application/zip\nContent-Transfer-Encoding: base64\nContent-Disposition: attachment; filename=factura.zip\n\n" + base64.encodebytes(cifrado) + b"--X--\n")
        piezas = self.mira("aviso.eml", correo)
        self.sale(piezas, EXE)
        self.no_verde(piezas)


class Escondites(Caso):
    """Cada truco: tiene que salir lo escondido, y no puede quedar en verde."""

    def comprueba(self, nombre, datos, carga=EXE):
        piezas = self.mira(nombre, datos)
        self.sale(piezas, carga)
        self.no_verde(piezas)

    def test_detras_de_una_foto(self):
        self.comprueba("foto.png", PNG + zip_de({"carga.exe": EXE}))
        self.comprueba("foto2.png", PNG + EXE)

    def test_dos_zip_seguidos(self):
        self.comprueba("a.zip", zip_de({"hola.txt": b"hola"}) + zip_de({"carga.exe": EXE}))

    def test_entrada_que_el_indice_no_menciona(self):
        d = zip_de({"hola.txt": b"hola" * 9, "carga.exe": EXE})
        primera, segunda, fin = d.find(b"PK\x01\x02"), d.rfind(b"PK\x01\x02"), d.rfind(b"PK\x05\x06")
        cola = bytearray(d[fin:])
        struct.pack_into("<HHI", cola, 8, 1, 1, segunda - primera)
        self.comprueba("a.zip", d[:segunda] + bytes(cola))

    def test_nombre_distinto_en_el_indice(self):
        self.comprueba("a.zip", zip_de({"foto.exe": EXE}).replace(b"foto.exe", b"foto.jpg", 1))

    def test_nombres_repetidos(self):
        import warnings
        import zipfile
        b = io.BytesIO()
        with warnings.catch_warnings(), zipfile.ZipFile(b, "w") as z:
            warnings.simplefilter("ignore")
            z.writestr("a.txt", b"hola")
            z.writestr("a.txt", EXE)
        self.comprueba("a.zip", b.getvalue())

    def test_zip_sin_indice(self):
        d = zip_de({"carga.exe": EXE})
        self.comprueba("a.zip", d[:d.rfind(b"PK\x01\x02")])

    def test_basura_delante(self):
        self.comprueba("a.zip", b"basura" * 50 + zip_de({"carga.exe": EXE}))

    def test_pagina_con_un_archivo_en_base64(self):
        carga = zip_de({"carga.exe": EXE})
        self.comprueba("a.html", b"<html><script>var a='" + base64.b64encode(carga) + b"'</script></html>")
        self.comprueba("b.txt", EXE.hex().encode())

    def test_comprimido_cortado(self):
        d = zip_de({"carga.exe": EXE + bytes(range(256)) * 20})
        self.no_verde(self.mira("a.zip", d[:-200]))
        self.no_verde(self.mira("a.gz", gzip.compress(EXE * 9)[:-40]))
        self.no_verde(self.mira("a.xz", lzma.compress(EXE * 9)[:-60]))
        self.no_verde(self.mira("a.7z", b"7z\xbc\xaf\x27\x1c" + b"\0\x04" + b"\1" * 200))

    def test_nombres_que_quieren_salirse(self):
        for nombre in ("../../../tmp/fuera.txt", "/etc/fuera.txt", "..\\..\\fuera.txt", "C:\\fuera.txt"):
            piezas = self.mira("a.zip", zip_de({nombre: b"contenido raro"}))
            self.sale(piezas, b"contenido raro")
            self.assertTrue(all(p.ruta.parent == self.taller.raiz for p in piezas[1:]))
        self.assertFalse(Path("/tmp/fuera.txt").exists())

    def test_enlace_que_apunta_fuera(self):
        b = io.BytesIO()
        with tarfile.open(fileobj=b, mode="w") as t:
            i = tarfile.TarInfo("enlace")
            i.type, i.linkname = tarfile.SYMTYPE, "/etc/passwd"
            t.addfile(i)
        self.assertNotIn(Path("/etc/passwd").read_bytes(), [p.ruta.read_bytes() for p in self.mira("a.tar", b.getvalue())])


class Limitado(Caso):
    def test_bomba(self):
        bomba = zip_de({f"{i}": b"\0" * 20_000_000 for i in range(4)})
        piezas = self.mira("a.zip", bomba, limites=Limites(archivo=10_000_000))
        self.no_verde(piezas)
        self.assertTrue(any("bomba" in f for p in piezas for f in p.fallos))
        self.no_verde(self.mira("a.zip", bomba, limites=Limites(total=30_000_000)))

    def test_demasiado_hondo_o_demasiados(self):
        datos = b"hola"
        for n in range(8):
            datos = zip_de({f"{n}.zip": datos})
        self.no_verde(self.mira("a.zip", datos, limites=Limites(nivel=5)))
        self.no_verde(self.mira("a.zip", zip_de({str(i): str(i) for i in range(60)}), limites=Limites(piezas=30)))

    def test_sin_tiempo(self):
        self.no_verde(self.mira("a.zip", zip_de({"a": "b"}), limites=Limites(segundos=-1)))

    def test_zip_que_se_come_a_si_mismo(self):
        z = zlib.compressobj(9, zlib.DEFLATED, -15)
        z.compress(b"\0" * 1000)
        d = zip_de({"a.bin": b"\0" * 1000})
        indice = d.find(b"PK\x01\x02")
        fin = d.rfind(b"PK\x05\x06")
        copias = bytearray(d[:indice] + d[indice:fin] * 500 + d[fin:])
        struct.pack_into("<HHI", copias, len(copias) - 14, 500, 500, (fin - indice) * 500)
        self.assertLessEqual(len(self.mira("a.zip", bytes(copias))), 502)


class Normales(Caso):
    def test_lo_normal_sale_verde(self):
        self.limpia("a.zip", zip_de({"leeme.txt": "Hola", "foto.png": PNG, "datos.json": "{}", "web/index.html": "<html><body>Hola</body></html>"}))
        self.limpia("foto.png", PNG)
        self.limpia("vacio.txt", b"")
        self.limpia("programa.exe", EXE)
        self.assertLess(self.nivel(self.mira("a.jar", zip_de({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n"}))), NARANJA)


if __name__ == "__main__":
    unittest.main()
