"""Correos que suplantan, enlaces, permisos y la vigilancia. Los dominios falsos son .example o inventados y no se visita ninguno."""
import io
import json
import os
import struct
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from base import Caso, ole_de, programa, zip_de
from inquisitorium import cli, engano, paquetes, salida, vigilar
from inquisitorium.modelo import NARANJA, NOTA, ROJO
from inquisitorium.veredicto import juzgar


def correo_de(remite: str, cuerpo: str = "Hola", extra: str = "", tipo: str = "html") -> str:
    return f"From: {remite}\nTo: tu@example.com\nSubject: Aviso\n{extra}MIME-Version: 1.0\nContent-Type: text/{tipo}; charset=utf-8\n\n{cuerpo}\n"


class Dominios(unittest.TestCase):
    def test_lo_que_manda(self):
        for host, base in (("correos.es.pago.top", "pago.top"), ("www.agenciatributaria.gob.es", "agenciatributaria.gob.es"), ("a.b.co.uk", "b.co.uk"), ("x.es", "x.es")):
            self.assertEqual(engano.base_de(host), base)

    def test_imitaciones(self):
        for host, marca in (("correos-es.top", "Correos"), ("correos.es.pago.top", "Correos"), ("agenciatributaria.devolucion.info", "la Agencia Tributaria"),
                            ("caixabannk.com", "CaixaBank"), ("caixabank-seguridad.com", "CaixaBank"), ("bbva.acceso-cliente.xyz", "BBVA"), ("paypa1.com", "PayPal"),
                            ("dgt-multas.online", "la DGT"), ("caixabank.co", "CaixaBank"), ("correos.top", "Correos"), ("seg-social.tramites.site", "la Seguridad Social"), ("sede.agenciatributaria-gob.es", "la Agencia Tributaria"),
                            ("xn--bbv-8cd.com", "BBVA")):
            with self.subTest(host):
                m = engano.imita_a(host)
                self.assertEqual(m and m.nombre, marca)

    def test_los_que_no_imitan_a_nadie(self):
        for host in ("www.correos.es", "sede.agenciatributaria.gob.es", "correos.miempresa.es", "correos.cl", "bbva.mx", "santander.es", "turismodesantander.com", "ajuntament.sabadell.cat",
                     "github.com", "elpais.com", "correoweb.example", "mail.google.com", "s3.eu-west-1.amazonaws.com", "endesaclientes.com", "ing.unlp.edu.ar", "dhl.de", "hacienda.example", "amazon.nl", "paypal.co.uk", "movistar.com.ar", "santander.pt", "www.google.com"):
            with self.subTest(host):
                self.assertIsNone(engano.imita_a(host))

    def test_enlaces_con_trampa(self):
        for url in ("https://www.correos.es@pago.example/x", "http://192.0.2.7/login", "http://3221225991/", "https://www.аpple.com/"):
            with self.subTest(url):
                self.assertTrue(engano.mira_enlace(url)[1].fuertes)
        self.assertEqual(engano.mira_enlace("https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fbbva.pago.top%2Fa&data=1")[0], "bbva.pago.top")
        self.assertTrue(engano.mira_enlace("https://bit.ly/abc")[1].flojas)
        for raro in ("", "http://", "http://[", "https://%%%", "mailto:a@b.es", "x" * 5000):
            engano.mira_enlace(raro)


class Correos(Caso):
    def test_suplantaciones_seguras(self):
        malos = {
            "remite falso y enlace que pone otra cosa": correo_de("Correos <info@paquetes-hoy.top>", '<a href="https://pago.top/x">www.correos.es</a>'),
            "remite falso y DMARC": correo_de("Agencia Tributaria <aviso@devoluciones.info>", extra="Authentication-Results: mx.example.com; spf=pass; dmarc=fail header.from=devoluciones.info\n"),
            "el enlace pone Correos y lleva a su propia web": correo_de("Correos <avisos@retenido.example>", '<a href="https://retenido.example/pago">www.correos.es/seguimiento</a>'),
            "dominio que imita y enlace a un número": correo_de("Atención <no-reply@caixabank-clientes.com>", '<a href="http://192.0.2.9/a">Entrar</a>'),
            "formulario dentro": correo_de("Netflix <cuenta@pagos.example>", '<form action="https://x.example"><input type="password"></form>'),
        }
        for nombre, texto in malos.items():
            with self.subTest(nombre):
                piezas = self.mira("a.eml", texto)
                self.assertEqual(self.nivel(piezas), ROJO, [p.senales for p in piezas])

    def test_buzon_entero(self):
        bueno = correo_de("Ana <ana@example.com>").replace("Aviso", "Hola")
        malo = correo_de("Correos <info@paquetes-hoy.top>", '<a href="https://pago.top/x">www.correos.es</a>')
        piezas = self.mira("buzon.mbox", "".join(f"From x@example.com Sat Dec 26 10:00:00 2026\n{t}\n" for t in (bueno, bueno, malo)))
        self.assertIn("En «Aviso». Suplanta a Correos", [s.texto for s in piezas[0].senales])

    def test_una_sola_pista_es_naranja(self):
        for texto in (correo_de("BBVA <ofertas@boletin.example>"), correo_de("Ana <ana@example.com>", "https://correos-es.top/paquete", tipo="plain"), correo_de('"soporte@banco.example" <x@otro.example>')):
            self.assertEqual(self.nivel(self.mira("a.eml", texto)), NARANJA)

    def test_correos_normales(self):
        for nombre, texto in {
            "oficial": correo_de("Correos <notificaciones@correos.es>", '<a href="https://www.correos.es/envio">Sigue tu envío</a>'),
            "boletín": correo_de("El Diario <hola@eldiario.example>", '<a href="https://click.boletines.example/a">www.eldiario.example</a><img src="https://x.example/p.gif">'),
            "lista": correo_de('"ana@example.org via Lista" <lista@listas.example>', extra="List-Id: <lista.listas.example>\n"),
            "tienda": correo_de("Tienda <hola@tienda.example>", '<a href="https://clic.tienda.example/r?1">www.correos.es</a>'),
            "Amazon de otro país": correo_de("Amazon.nl <bestelling@amazon.nl>"), "Santander de Portugal": correo_de("Santander <info@santander.pt>"),
            "alguien de Santander": correo_de("Ayuntamiento de Santander <registro@santander.es>"),
            "enlace entre paréntesis": correo_de("Ana <ana@example.com>", "Mira (https://www.facebook.com) y [https://www.bbva.es].", tipo="plain"),
            "persona": correo_de("María Correos García <maria@example.com>", "Te paso esto: https://es.wikipedia.org/wiki/Correos", tipo="plain"),
        }.items():
            with self.subTest(nombre):
                self.limpia("a.eml", texto)

    def test_respuesta_a_otra_cuenta_es_solo_una_nota(self):
        piezas = self.mira("a.eml", correo_de("Pepe <pepe@empresa.example>", extra="Reply-To: pepe.empresa@gmail.com\n"))
        self.assertEqual(self.nivel(piezas), NOTA)

    def test_pagina_adjunta_que_pide_la_clave(self):
        texto = ("From: a@example.com\nSubject: x\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=X\n\n--X\nContent-Type: text/plain\n\nMira\n--X\n"
                 "Content-Type: text/html\nContent-Disposition: attachment; filename=factura.html\n\n<form><input name=u><input type='password'></form>\n--X--\n")
        self.assertEqual(self.nivel(self.mira("a.eml", texto)), NARANJA)
        self.assertLess(self.nivel(self.mira("acceso.html", "<form><input type='password'></form>")), NARANJA)

    def test_correo_de_outlook(self):
        def u(t):
            return t.encode("utf-16-le")
        msg = ole_de({"__properties_version1.0": b"\0" * 32, "__substg1.0_0037001F": u("Factura"), "__substg1.0_0C1A001F": u("Correos"), "__substg1.0_5D01001F": u("info@paquetes-hoy.top"),
                      "__substg1.0_10130102": '<a href="https://pago.top/x">www.correos.es</a> La contraseña es: Cobro26'.encode(),
                      "__attach_version1.0_#00000000/__substg1.0_3707001F": u("factura.pdf.exe"), "__attach_version1.0_#00000000/__substg1.0_37010102": programa()})
        piezas = self.mira("aviso.msg", msg)
        self.assertEqual([p.nombre for p in piezas], ["aviso.msg", "mensaje.eml", "factura.pdf.exe", "mensaje.html"], [(p.nombre, p.tipo, p.fallos) for p in piezas])
        reglas = {s.regla for p in piezas for s in p.senales if s.nivel == ROJO}
        self.assertEqual(reglas, {"doble-extension", "suplantacion"})
        self.assertIn("Cobro26", self.taller.escritas[0])
        self.assertFalse([p.fallos for p in piezas if p.fallos])

    def test_nombre_con_relleno_invisible(self):
        nombre = ("factura.pdf.exe" + "\0" * 3 + "x").encode("utf-16-le")
        piezas = self.mira("a.msg", ole_de({"__substg1.0_10000102": b"Hola", "__attach_version1.0_#00000000/__substg1.0_3707001F": nombre, "__attach_version1.0_#00000000/__substg1.0_37010102": programa()}))
        self.assertIn("factura.pdf.exe", [p.nombre for p in piezas])
        self.assertEqual(self.nivel(piezas), ROJO)

    def test_correo_de_outlook_dentro_de_otro(self):
        u = lambda t: t.encode("utf-16-le")  # noqa: E731
        d = "__attach_version1.0_#00000000/__substg1.0_3701000D/"
        msg = ole_de({"__substg1.0_0037001F": u("Reenvío"), "__substg1.0_1000001F": u("Mira esto"), d + "__substg1.0_0037001F": u("Dentro"),
                      d + "__attach_version1.0_#00000000/__substg1.0_3707001F": u("nota.pdf.scr"), d + "__attach_version1.0_#00000000/__substg1.0_37010102": programa()})
        self.assertIn("nota.pdf.scr", [p.nombre for p in self.mira("a.msg", msg)])


def manifiesto(textos: list[str], utf8: bool) -> bytes:
    cuerpo, donde = b"", []
    for t in textos:
        donde.append(len(cuerpo))
        cuerpo += bytes([len(t), len(t.encode())]) + t.encode() + b"\0" if utf8 else struct.pack("<H", len(t)) + t.encode("utf-16-le") + b"\0\0"
    inicio = 28 + 4 * len(textos)
    tabla = struct.pack("<HHIIIIII", 1, 28, inicio + len(cuerpo), len(textos), 0, 0x100 if utf8 else 0, inicio, 0) + struct.pack(f"<{len(textos)}I", *donde) + cuerpo
    return struct.pack("<HHI", 3, 8, 8 + len(tabla)) + tabla


class Permisos(Caso):
    def test_android(self):
        p = "android.permission."
        for utf8 in (True, False):
            with self.subTest(utf8=utf8):
                troyano = zip_de({"AndroidManifest.xml": manifiesto(["manifest", p + "READ_SMS", p + "BIND_ACCESSIBILITY_SERVICE", p + "SYSTEM_ALERT_WINDOW"], utf8), "classes.dex": b"dex\n035\0" + b"\0" * 200})
                self.assertEqual(self.nivel(self.mira("banco.apk", troyano)), NARANJA)
                normal = zip_de({"AndroidManifest.xml": manifiesto(["manifest", p + "CAMERA", p + "INTERNET"], utf8)})
                piezas = self.mira("foto.apk", normal)
                self.assertEqual(self.nivel(piezas), NOTA)
                self.assertIn("La app puede usar la cámara", [s.texto for q in piezas for s in q.senales])
        self.no_verde(self.mira("rota.apk", zip_de({"AndroidManifest.xml": b"\x03\0\x08\0" + b"\xff" * 60})))

    def test_extension(self):
        m = {"manifest_version": 3, "name": "x", "permissions": ["cookies", "storage"], "host_permissions": ["<all_urls>"]}
        piezas = self.mira("x.xpi", zip_de({"manifest.json": json.dumps(m), "a.js": "1"}))
        self.assertEqual(self.nivel(piezas), NOTA)
        self.assertIn("leer y cambiar todo lo que ves", " ".join(s.texto for p in piezas for s in p.senales))
        dentro = zip_de({"manifest.json": json.dumps(m)})
        for cabeza in (struct.pack("<II", 3, 40) + b"x" * 40, struct.pack("<III", 2, 30, 20) + b"x" * 50):
            self.assertIn("manifest.json", [p.nombre for p in self.mira("x.crx", b"Cr24" + cabeza + dentro)])
        for roto in (b"Cr24", b"Cr24" + b"\xff" * 90):
            self.no_verde(self.mira("x.crx", roto))
        for otro in ("{}", "[1]", '{"manifest_version": 3, "permissions": 5, "content_scripts": [1]}', '{"manifest_version": 2, "content_scripts": [{"matches": 5}]}', '{"manifest_version":'):
            self.limpia("a.zip", zip_de({"manifest.json": otro}))


class Enlace(unittest.TestCase):
    def orden(self, *argumentos):
        fuera, error = io.StringIO(), io.StringIO()
        with redirect_stdout(fuera), redirect_stderr(error):
            codigo = cli.main(list(argumentos))
        return codigo, fuera.getvalue() + error.getvalue()

    def test_de_quien_es(self):
        for url, codigo, frase in (("https://www.correos.es/x", 0, "Es de Correos."), ("https://sede.administracion.gob.es", 0, "administración pública"), ("https://correos-es.top/pago", 1, "correos-es.top"),
                                   ("https://correos.es@192.0.2.1/", 2, "No entres"), ("https://blog.example/a", 1, "No sé de quién es"), ("hola", 3, "no parece un enlace"), ("pago-bbva.xyz/a\x1b[2J", 1, "pago-bbva.xyz")):
            with self.subTest(url):
                salio, texto = self.orden("enlace", url)
                self.assertEqual(salio, codigo, texto)
                self.assertIn(frase, texto)
                self.assertNotIn("\x1b[2J", texto)


class Vigilar(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.d = Path(d.name)
        self.carpeta = self.d / "Descargas"
        self.carpeta.mkdir()

    def test_solo_lo_nuevo_y_ya_terminado(self):
        (self.carpeta / "vieja.txt").write_text("x")
        vistos = vigilar.foto(self.carpeta)
        for nombre in ("nueva.zip", "a.crdownload", ".oculto", "vacia.txt"):
            (self.carpeta / nombre).write_text("" if nombre == "vacia.txt" else "hola")
        (self.carpeta / "enlace").symlink_to("/etc/passwd")
        uno = vigilar.foto(self.carpeta)
        self.assertEqual(vigilar.nuevos(vistos, vistos, uno), [])  # puede seguir bajando
        self.assertEqual([r.name for r in vigilar.nuevos(vistos, uno, vigilar.foto(self.carpeta))], ["nueva.zip"])

    def test_vuelta_entera(self):
        dicho, avisos = [], []

        def revisa(rutas, *_):
            from inquisitorium.modelo import Pieza, Senal
            p = Pieza(0, rutas[0], rutas[0].name, None, 0, tam=1, sha256="ab" * 32)
            p.senales = [Senal(ROJO, "Malo", "ClamAV", "Malo")]
            return {"piezas": [p], "motores": [], "problemas": {}, "parado": "", "segundos": 0, "celda": True}

        pasos = iter([lambda: (self.carpeta / "--raro.exe").write_text("x"), lambda: None, lambda: None])
        with mock.patch.object(vigilar, "revisar", revisa), mock.patch.object(vigilar, "avisar", lambda *a: avisos.append(a)), mock.patch.object(vigilar.time, "sleep", lambda s: next(pasos)()), \
                mock.patch.dict(os.environ, {"INQUISITORIUM_DATOS": str(self.d / "datos")}):
            vigilar.vigilar(self.carpeta, aparta=True, di=dicho.append, vueltas=3)
        self.assertTrue(any("rojo" in x and "--raro.exe" in x for x in dicho), dicho)
        self.assertEqual(len(avisos), 1)
        self.assertEqual(list(self.carpeta.iterdir()), [])
        self.assertTrue(any("falsa alarma: mv -n" in x and "'" not in x.split("mv -n")[0] for x in dicho), dicho)
        apartado = next((self.d / "datos/apartados").glob("*.apartado"))
        self.assertEqual(apartado.stat().st_mode & 0o777, 0o400)
        self.assertIn("--raro.exe", (self.d / "datos/apartados/lista.jsonl").read_text())

    def test_carpeta_de_descargas(self):
        (self.d / ".config").mkdir()
        (self.d / ".config/user-dirs.dirs").write_text('XDG_DOWNLOAD_DIR="$HOME/Descargas"\n')
        with mock.patch.object(Path, "home", lambda: self.d), mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": ""}):
            self.assertEqual(vigilar.descargas(), self.carpeta)


class Titulos(unittest.TestCase):
    def juzga(self, *senales, listos=("ClamAV", "YARA")):
        """senales: (motor, regla) sobre una pieza, o listas para poner una pieza dentro de otra."""
        from inquisitorium.modelo import Pieza, Senal
        from inquisitorium.motores import Motor
        piezas = []
        for i, suyas in enumerate(senales):
            p = Pieza(i, None, f"a{i}", i - 1 if i else None, i, tipo="zip", sha256=f"{i}" * 64, hijos=int(i + 1 < len(senales)))
            p.senales = [Senal(n[0] if n else ROJO, regla, motor, regla) for motor, regla, *n in suyas]
            piezas.append(p)
        return juzgar({"piezas": piezas, "motores": [Motor(m, m in listos) for m in ("ClamAV", "YARA")], "problemas": {}, "parado": "", "segundos": 0, "celda": True})

    def test_quien_acusa(self):
        for piezas, titulo, grupo in (
            ([[("ClamAV", "Win.Trojan.A")]], "ClamAV dice que es malicioso, y es el único.", "Malicioso según ClamAV"),
            ([[("YARA", "MAL_X")]], "YARA dice que es malicioso, y es el único.", "Malicioso según YARA"),
            ([[("ClamAV", "Win.Trojan.A"), ("YARA", "MAL_X")]], "ClamAV y YARA coinciden", "Malicioso"),
            ([[("ClamAV", "Win.Trojan.A")], [], [("YARA", "MAL_X")]], "ClamAV y YARA coinciden", "Malicioso"),  # uno el ZIP y otro lo de dentro
            ([[("ClamAV", "Win.Trojan.A")], [("inquisitorium", "ladron")]], "ClamAV y las señales propias coinciden", "Malicioso"),
            ([[("inquisitorium", "ladron")]], "Hace cosas propias de un programa malicioso", "Malicioso por lo que hace"),
            ([[("MalwareBazaar", "bazaar")]], "Es un virus conocido", "Malicioso"),
        ):
            with self.subTest(titulo):
                r = self.juzga(*piezas)
                self.assertIn(titulo, r["titulo"])
                self.assertEqual({g[0] for g in salida._grupos(r) if g[1]}, {grupo})
                self.assertEqual(bool(salida.falsa_alarma(r)), "único" in titulo)

    def test_a_quien_se_avisa(self):
        for motor, regla, sitio in (("ClamAV", "Win.Trojan.A-1", "clamav.net/reports/fp"), ("ClamAV", "Win.Trojan.A-1.UNOFFICIAL", "no es de las oficiales"), ("YARA", "MAL_X", "yara-forge/issues")):
            self.assertIn(sitio, salida.falsa_alarma(self.juzga([(motor, regla)]))[-1])

    def test_si_falta_un_motor_no_hay_segunda_opinion(self):
        r = self.juzga([("ClamAV", "Win.Trojan.A")], listos=("ClamAV",))
        self.assertEqual(r["titulo"], "No lo abras sin comprobarlo. ClamAV dice que es malicioso.")
        self.assertIn("No hay segunda opinión", salida.falsa_alarma(r)[0])

    def test_lo_que_dice_virustotal_se_cuenta(self):
        r = self.juzga([("ClamAV", "Win.Trojan.A"), ("VirusTotal", "virustotal-limpio", NOTA)])
        self.assertIn("virustotal-limpio.", salida.falsa_alarma(r))
        # Que lo de dentro esté limpio en VirusTotal no borra lo que dice del comprimido.
        r = self.juzga([("VirusTotal", "virustotal")], [("VirusTotal", "virustotal", NARANJA)])
        self.assertEqual([p.nombre for p in r["malos"]], ["a0"])

    def titulo(self, *reglas):
        from inquisitorium.modelo import Pieza, Senal
        p = Pieza(0, None, "a", None, 0)
        p.senales = [Senal(ROJO, r, "inquisitorium", r) for r in reglas]
        r = juzgar({"piezas": [p], "motores": [], "problemas": {}, "parado": "", "segundos": 0, "celda": True})
        return r["titulo"], [g[0] for g in salida._grupos(r) if g[1]], salida.que_hacer(r)

    def test_no_llama_malicioso_a_lo_que_solo_engana(self):
        self.assertEqual(self.titulo("doble-extension")[:2], ("No lo abras. Es un programa que se hace pasar por otra cosa.", ["Engañoso"]))
        self.assertEqual(self.titulo("suplantacion")[0], "Es un engaño. No contestes ni pulses sus enlaces.")
        self.assertEqual(self.titulo("doble-extension", "Win.Trojan")[:2], ("No lo abras. Hace cosas propias de un programa malicioso.", ["Malicioso por lo que hace"]))
        self.assertIn("EICAR", self.titulo("eicar")[0])
        self.assertEqual(self.titulo("eicar")[2], [])
        self.assertTrue(any("tu banco" in c for c in self.titulo("suplantacion")[2]))


class Paquetes(unittest.TestCase):
    def test_cada_linux_lo_suyo(self):
        for gestor, orden in (("apt", "sudo apt install clamav"), ("pacman", "sudo pacman -S clamav"), ("dnf", "sudo dnf install clamav clamav-update"), ("", "instala el paquete clamav")):
            with mock.patch.object(paquetes.shutil, "which", lambda p: p == gestor):
                self.assertEqual(paquetes.instalar("clamav"), orden)


if __name__ == "__main__":
    unittest.main()
