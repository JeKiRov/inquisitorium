"""La herramienta entera: celda, motores, veredicto, salida y comando."""
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from base import EICAR, programa, zip_de
from inquisitorium import aislar, cli, consultar, motores, veredicto
from inquisitorium.modelo import NARANJA, NOTA, ROJO, Limites, Pieza, Senal

REGLA = 'rule Prueba_Mala { meta: score = 80 description = "de mentira" strings: $a = "marca-inofensiva-1" condition: $a }\nrule SUSP_Prueba { strings: $a = "marca-inofensiva-2" condition: $a }\n'


def se_puede_encerrar() -> bool:
    try:
        aislar.comprobar_celda()
        return True
    except (aislar.SinCelda, OSError, subprocess.SubprocessError):
        return False


CELDA = se_puede_encerrar()


class Entero(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.d = Path(d.name)
        (self.d / "datos/clamav").mkdir(parents=True)
        self.fecha = datetime.now(timezone.utc)
        for parche in (mock.patch.dict(os.environ, {"INQUISITORIUM_DATOS": str(self.d / "datos")}), mock.patch.object(motores, "_fecha_clamav", lambda c: self.fecha),
                       mock.patch.object(motores, "base_clamav", lambda: self.d / "datos/clamav")):
            parche.start()
            self.addCleanup(parche.stop)
        motores.compilar(REGLA)
        # Una firma de juguete, para comprobar que ClamAV mira de verdad.
        (self.d / "datos/clamav/prueba.ndb").write_text("Prueba.Inofensiva:0:*:" + b"marca-inofensiva-3".hex() + "\n")
        self.con_clamav = bool(shutil.which("clamscan"))

    def juzga(self, archivos: dict, **ajustes) -> dict:
        carpeta = self.d / "entrada"
        shutil.rmtree(carpeta, ignore_errors=True)
        carpeta.mkdir()
        for nombre, datos in archivos.items():
            (carpeta / nombre).write_bytes(datos if isinstance(datos, bytes) else datos.encode())
        return veredicto.juzgar(aislar.revisar([carpeta], [], Limites(), celda=CELDA, **ajustes))

    def test_verde_solo_si_todo_esta_al_dia(self):
        r = self.juzga({"nota.txt": "hola", "a.zip": zip_de({"b.txt": "adiós"})})
        self.assertEqual(r["color"], "verde" if self.con_clamav else "naranja", r["pegas"])
        self.fecha -= timedelta(days=9)
        if self.con_clamav:
            self.assertEqual(self.juzga({"nota.txt": "hola"})["color"], "naranja")
        (motores.datos() / "reglas.json").unlink()
        self.assertEqual(self.juzga({"nota.txt": "hola"})["color"], "naranja")

    def test_yara_mira_hasta_el_fondo(self):
        r = self.juzga({"a.zip": zip_de({"b.zip": zip_de({"c.txt": "xx marca-inofensiva-1 xx"})})})
        self.assertEqual(r["color"], "rojo")
        self.assertEqual([p.nombre for p in r["malos"]], ["c.txt"])
        self.assertEqual(self.juzga({"a.zip": zip_de({"c.txt": "marca-inofensiva-2"})})["color"], "naranja")

    def test_clamav_mira_hasta_el_fondo(self):
        if not self.con_clamav:
            self.skipTest("falta clamscan")
        r = self.juzga({"a.zip": zip_de({"b.zip": zip_de({"c.txt": "xx marca-inofensiva-3 xx"})})})
        self.assertEqual((r["color"], [p.nombre for p in r["malos"]]), ("rojo", ["c.txt"]))

    def test_motor_roto_no_es_verde(self):
        (motores.datos() / "reglas.yac").write_bytes(b"roto")
        self.assertEqual(self.juzga({"nota.txt": "hola"})["color"], "naranja")
        if self.con_clamav:
            motores.compilar(REGLA)
            (self.d / "datos/clamav/mala.ndb").write_text("esto no es una firma\n")
            r = self.juzga({"nota.txt": "hola"})
            self.assertEqual(r["color"], "naranja", r["problemas"])

    def test_no_toca_lo_tuyo(self):
        self.juzga({"a.zip": zip_de({"c.txt": "marca-inofensiva-1"})})
        self.assertEqual([p.name for p in (self.d / "entrada").iterdir()], ["a.zip"])

    @unittest.skipUnless(CELDA, "aquí no se puede crear la celda")
    def test_la_celda_encierra(self):
        secreto = self.d / "secreto.txt"
        secreto.write_text("mío")
        (self.d / "t/tmp").mkdir(parents=True)
        (self.d / "e").write_text("x")
        orden = aislar._bwrap(self.d / "t", [(self.d / "e", "e")], [])
        prueba = ("import socket,os\n"
                  f"print(os.path.exists({str(secreto)!r}), os.path.exists({str(Path.home() / '.ssh')!r}), os.environ.get('USER'), end=' ')\n"
                  "try: socket.create_connection(('1.1.1.1', 53), 2); print('RED', end=' ')\nexcept OSError: print('sin red', end=' ')\n"
                  "try: open('/entrada/0', 'w'); print('ESCRIBE', end=' ')\nexcept OSError: print('no escribe', end=' ')\n"
                  "try: open('/usr/x', 'w'); print('ESCRIBE')\nexcept OSError: print('no escribe')\n")
        r = subprocess.run([*orden, os.path.abspath(sys.executable), "-I", "-c", prueba], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.stdout.strip(), "False False None sin red no escribe no escribe", r.stderr)

    def test_si_la_celda_se_cae_no_hay_veredicto(self):
        with mock.patch.object(sys, "executable", "/no/existe/python"), self.assertRaises((aislar.Fallo, OSError)):
            self.juzga({"nota.txt": "hola"})

    def orden(self, *argumentos):
        fuera, error = io.StringIO(), io.StringIO()
        extra = [] if CELDA else ["--sin-celda"]
        with redirect_stdout(fuera), redirect_stderr(error):
            codigo = cli.main([*argumentos, *extra])
        return codigo, fuera.getvalue(), error.getvalue()

    def test_el_comando(self):
        if not self.con_clamav:
            self.skipTest("falta clamscan")
        malo, bueno, informe = self.d / "malo.zip", self.d / "bueno.txt", self.d / "i.html"
        malo.write_bytes(zip_de({"<img src=x>.pdf.exe": programa(), "\x1b[2Jborra.txt": "hola"}))
        bueno.write_text("hola")
        self.assertEqual(self.orden(str(bueno))[0], 0)
        codigo, texto, _ = self.orden(str(malo), "--html", str(informe), "--todo")
        self.assertEqual(codigo, 2)
        self.assertIn("INQUISITORIUM ROJO", texto)
        self.assertNotIn("\x1b[2J", texto)
        self.assertIn("&lt;img src=x&gt;", informe.read_text())
        self.assertNotIn("<img", informe.read_text())
        codigo, texto, _ = self.orden(str(malo), "--json")
        self.assertEqual((codigo, json.loads(texto)["resultado"]), (2, "rojo"))
        self.assertEqual(json.loads(texto)["malicioso"][0]["ruta"][0], "malo.zip")
        self.assertEqual(self.orden("/no/existe")[0], 3)

    def test_solo_un_motor_marca_el_zip(self):
        """El caso de un falso positivo de ClamAV: marca un ZIP inofensivo y nada de lo que lleva dentro."""
        if not self.con_clamav:
            self.skipTest("falta clamscan")
        for dentro, titulo in (({"nota.txt": "hola"}, "No lo abras sin comprobarlo. ClamAV dice que es malicioso, y es el único."),
                               ({"factura.pdf.exe": programa()}, "No lo abras. Es un programa disfrazado, y ClamAV dice que es malicioso.")):
            with self.subTest(titulo):
                bueno = zip_de(dentro)
                (self.d / "prueba.zip").write_bytes(bueno)
                (self.d / "datos/clamav/falsa.hsb").write_text(f"{hashlib.sha256(bueno).hexdigest()}:{len(bueno)}:Win.Trojan.Falsa-1\n")
                codigo, texto, _ = self.orden(str(self.d / "prueba.zip"), "--html", str(self.d / "i.html"))
                self.assertEqual(codigo, 2, texto)  # sigue siendo rojo: un motor solo también puede acertar
                for frase in (titulo, "Malicioso según ClamAV", "Win.Trojan.Falsa-1", "solo lo dice ClamAV. YARA y las señales propias también lo han mirado", "eso no prueba que sea inofensivo",
                              "Marca prueba.zip como conjunto", "gui/file/" + hashlib.sha256(bueno).hexdigest(), "avisa a quien mantiene esa firma", "ni lo borres hasta comprobarlo"):
                    self.assertIn(frase, texto)
                self.assertEqual("El engaño no es una falsa alarma" in texto, "factura.pdf.exe" in dentro)
                self.assertIn("¿Y si es una falsa alarma?", (self.d / "i.html").read_text())
                ficha = json.loads(self.orden(str(self.d / "prueba.zip"), "--json")[1])
                self.assertEqual((ficha["resultado"], ficha["sin_confirmar"], ficha["malicioso"][0]["acusan"]), ("rojo", True, ["ClamAV"]))

    def test_cuando_coinciden_no_se_siembran_dudas(self):
        if not self.con_clamav:
            self.skipTest("falta clamscan")
        (self.d / "a.zip").write_bytes(zip_de({"c.txt": "marca-inofensiva-1 marca-inofensiva-3"}))
        _, texto, _ = self.orden(str(self.d / "a.zip"))
        self.assertIn("ClamAV y YARA coinciden en que es malicioso", texto)
        self.assertNotIn("falsa alarma", texto)
        self.assertIn("Si no lo has abierto, bórralo.", texto)

    def test_eicar_entero(self):
        self.assertEqual(self.juzga({"a.zip": zip_de({"eicar.com": EICAR})})["color"], "rojo")


class Respuesta(unittest.TestCase):
    """Lo que vuelve de la celda es texto ajeno."""

    def test_se_limpia(self):
        self.assertEqual(aislar.limpio("a\x1b[31m\u202eb\n"), "a�[31m�b�")
        base = {"parado": "", "problemas": {}, "segundos": 1}
        pieza = {"id": 0, "nombre": "\x1b]0;x\x07", "padre": None, "nivel": 0, "tam": 1, "sha256": "no", "tipo": "x", "hijos": 0, "repetida": None, "clave": "", "fallos": [], "senales": [[99, "t", "m", "r"]]}
        p = aislar._revisa_respuesta({**base, "piezas": [pieza]})["piezas"][0]
        self.assertEqual((p.nombre, p.sha256, p.senales[0].nivel), ("�]0;x�", "", ROJO))
        for malo in ({"padre": 5}, {"padre": 0}, {"tam": "x"}, {"senales": 3}):
            with self.subTest(malo), self.assertRaises(aislar.Fallo):
                aislar._revisa_respuesta({**base, "piezas": [{**pieza, **malo}]})


class Veredicto(unittest.TestCase):
    def test_el_culpable_es_lo_de_dentro(self):
        zip_, dentro = Pieza(0, None, "a.zip", None, 0, sha256="a"), Pieza(1, None, "b.exe", 0, 1, sha256="b")
        for p in (zip_, dentro):
            p.senales = [Senal(ROJO, "Virus", "ClamAV", "Virus")]
        r = veredicto.juzgar({"piezas": [zip_, dentro], "motores": [], "problemas": {}, "parado": ""})
        self.assertEqual([p.nombre for p in r["malos"]], ["b.exe"])

    def test_sin_archivos_no_hay_verde(self):
        self.assertEqual(veredicto.juzgar({"piezas": [], "motores": [], "problemas": {}, "parado": ""})["color"], "naranja")

    def test_niveles_de_yara(self):
        for nombre, nota, nivel in (("Lockbit_Ransom", 75, ROJO), ("SIGNATURE_BASE_SUSP_Algo", 75, NARANJA), ("Algo", 65, NARANJA), ("SIGNATURE_BASE_HKTL_Mimikatz", 80, ROJO)):
            self.assertEqual(motores.nivel_yara(nombre, nota), nivel, nombre)

    def test_fecha_de_las_firmas(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(motores._fecha_clamav(Path(d)))
            Path(d, "daily.cld").write_bytes(b"ClamAV-VDB:20 Dec 2026 09-26 -0500:27500:2070000:90:x:x:svc:1766240000".ljust(512) + b"\0" * 100)
            self.assertEqual(motores._fecha_clamav(Path(d)).isoformat(), "2026-12-20T09:26:00-05:00")

    def test_clamav_se_entiende(self):
        p = Pieza(7, None, "a", None, 0)
        motores.lee_clamav({7: p}, "/t/lista/0000007: PUA.Win.Tool.X FOUND\n/t/lista/0000007: Win.Trojan.Agent-1 FOUND\n/t/lista/0000009: Otro FOUND\n")
        self.assertEqual(sorted(s.nivel for s in p.senales), [NARANJA, ROJO])
        q = Pieza(8, None, "b", None, 0)
        motores.lee_clamav({8: q}, "/t/lista/0000008: Heuristics.Limits.Exceeded.MaxFileSize FOUND\n")
        self.assertTrue(q.fallos)


class Firmas(unittest.TestCase):
    def test_lo_que_clamav_solo_sospecha_no_es_rojo(self):
        for firma, nivel in (("Win.Trojan.Agent-1", ROJO), ("Zip.Suspect.WinDoubleExtension-zippwd", NARANJA), ("PUA.Win.Tool.X-1", NARANJA), ("Heuristics.Phishing.Email", NARANJA), ("Win.Trojan.Suspectus-1", ROJO)):
            with self.subTest(firma):
                p = Pieza(3, None, "a.zip", None, 0)
                motores.lee_clamav({3: p}, f"/x/lista/0000003: {firma} FOUND\n")
                self.assertEqual([s.nivel for s in p.senales], [nivel])


class Consulta(unittest.TestCase):
    def test_primero_lo_acusado_y_se_cuenta_si_sale_limpio(self):
        exe = Pieza(0, None, "a.exe", None, 0, tam=5, sha256="a" * 64, tipo="pe")
        texto = Pieza(1, None, "nota.txt", 0, 1, tam=5, sha256="b" * 64, tipo="texto", senales=[Senal(ROJO, "Win.Trojan.X", "ClamAV", "Win.Trojan.X")])
        self.assertEqual([p.nombre for p in consultar.interesantes([exe, texto])], ["nota.txt", "a.exe"])
        respuestas = iter([{"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "undetected": 70}}}}, None])
        with mock.patch.object(consultar, "_pide", lambda _: next(respuestas)), mock.patch.dict(os.environ, {"MALWAREBAZAAR_CLAVE": "", "VIRUSTOTAL_CLAVE": "k"}):
            consultar.consultar([exe, texto], duerme=lambda s: None)
        self.assertEqual(texto.senales[-1].texto, "Ninguno de los 70 antivirus de VirusTotal lo marca")
        self.assertEqual((exe.senales[0].nivel, exe.senales[0].texto), (NOTA, "VirusTotal no lo ha visto nunca"))

    def test_solo_sale_la_huella(self):
        exe = Pieza(0, None, "nomina-secreta.exe", None, 0, tam=5, sha256="a" * 64, tipo="pe")
        foto = Pieza(1, None, "foto.png", 0, 1, tam=5, sha256="b" * 64, tipo="png")
        pedidos = []

        def contesta(peticion):
            pedidos.append(f"{peticion.full_url} {peticion.data} {peticion.headers}")
            if "abuse" in peticion.full_url:
                return {"query_status": "ok", "data": [{"signature": "AgentTesla"}]}
            return {"data": {"attributes": {"last_analysis_stats": {"malicious": 2, "undetected": 60}}}}

        with mock.patch.object(consultar, "_pide", contesta), mock.patch.dict(os.environ, {"MALWAREBAZAAR_CLAVE": "k1", "VIRUSTOTAL_CLAVE": "k2"}):
            dicho = consultar.consultar([exe, foto], duerme=lambda s: None)
        self.assertEqual(len(pedidos), 2)
        self.assertFalse([x for x in pedidos if "nomina" in x or "b" * 64 in x])
        self.assertEqual([s.nivel for s in exe.senales], [ROJO, NARANJA])
        self.assertIn("1 huellas consultadas de 1", " ".join(dicho))

    def test_sin_clave_o_sin_red(self):
        p = Pieza(0, None, "a.exe", None, 0, tam=5, sha256="a" * 64, tipo="pe")
        with mock.patch.dict(os.environ, {"MALWAREBAZAAR_CLAVE": "", "VIRUSTOTAL_CLAVE": ""}):
            self.assertIn("falta la clave", consultar.consultar([p])[0])
        with mock.patch.dict(os.environ, {"MALWAREBAZAAR_CLAVE": "k", "VIRUSTOTAL_CLAVE": ""}), mock.patch.object(consultar, "_pide", side_effect=OSError("sin red")):
            self.assertIn("ha dejado de contestar", consultar.consultar([p])[0])
        self.assertFalse(p.senales)


if __name__ == "__main__":
    unittest.main()
