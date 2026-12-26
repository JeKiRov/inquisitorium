"""Correos y enlaces que se hacen pasar por otro: Correos, Hacienda, tu banco…

No se conecta a ningún sitio: mira quién dice ser, desde dónde llega y adónde llevan sus enlaces.
Una sola pista es NARANJA. Hacen falta dos de distinto tipo para decir que es un engaño.
"""
from __future__ import annotations

import email
import email.errors
import email.header
import email.policy
import email.utils
import ipaddress
import re
import unicodedata
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import parse_qs, urlsplit

from .modelo import NARANJA, NOTA, ROJO, Pieza


@dataclass(frozen=True)
class Marca:
    nombre: str
    dice: str                 # cómo se presenta en el nombre del remitente
    fichas: tuple[str, ...]   # palabras que delatan a un dominio que la imita
    dominios: tuple[str, ...]


def _m(nombre: str, dice: str, fichas: str, dominios: str) -> Marca:
    return Marca(nombre, dice, tuple(fichas.split()), tuple(dominios.split()))


MARCAS = (
    _m("Correos", r"^(grupo )?correos( express| espana)?\b", "correos correosexpress", "correos.es correos.com correosexpress.com correosexpress.es"),
    _m("la Agencia Tributaria", r"agencia tributaria|^aeat\b|^hacienda$", "agenciatributaria aeat", "agenciatributaria.es aeat.es agenciatributaria.gob.es"),
    _m("la DGT", r"^dgt\b|direccion general de trafico", "dgt", "dgt.es"),
    _m("la Seguridad Social", r"seguridad social|^tgss\b", "seguridadsocial seg-social tgss", "seg-social.es seg-social.gob.es"),
    _m("el SEPE", r"^sepe\b|servicio publico de empleo", "sepe", "sepe.es sepe.gob.es"),
    _m("la Policía Nacional", r"policia nacional", "policianacional", "policia.es policia.gob.es"),
    _m("la Guardia Civil", r"guardia civil", "guardiacivil", "guardiacivil.es guardiacivil.org"),
    _m("Banco Santander", r"^(banco )?santander( espana)?$|banco santander", "bancosantander gruposantander santanderbank santanderonline", "bancosantander.es santander.com santander.es gruposantander.es gruposantander.com"),
    _m("BBVA", r"\bbbva\b", "bbva", "bbva.es bbva.com"),
    _m("CaixaBank", r"\bcaixabank\b|^la caixa$|^imagin$", "caixabank lacaixa caixabanknow", "caixabank.es caixabank.com caixabankresearch.com lacaixa.es imagin.com"),
    _m("Banco Sabadell", r"^(banco? )?sabadell$|\bbanco? sabadell\b", "bancosabadell bancsabadell", "bancsabadell.com bancosabadell.com sabadell.com grupbancsabadell.com"),
    _m("Bankinter", r"\bbankinter\b", "bankinter", "bankinter.com bankinter.es"),
    _m("ING", r"^ing( espana| direct| bank)?$", "ingdirect", "ing.es ing.com ingdirect.es"),
    _m("Unicaja", r"\bunicaja\b", "unicaja unicajabanco", "unicajabanco.es unicaja.es unicajabanco.com"),
    _m("Kutxabank", r"\bkutxabank\b", "kutxabank", "kutxabank.es kutxabank.com"),
    _m("Ibercaja", r"\bibercaja\b", "ibercaja", "ibercaja.es ibercaja.com fundacionibercaja.es"),
    _m("ABANCA", r"\babanca\b", "abanca", "abanca.com"),
    _m("Openbank", r"\bopenbank\b", "openbank", "openbank.es openbank.com"),
    _m("Bizum", r"\bbizum\b", "bizum", "bizum.es bizum.com"),
    _m("Endesa", r"\bendesa\b", "endesa", "endesa.com endesa.es endesaclientes.com endesaonline.com enel.com"),
    _m("Iberdrola", r"\biberdrola\b", "iberdrola", "iberdrola.es iberdrola.com fundacioniberdrolaespana.org"),
    _m("Movistar", r"\bmovistar\b", "movistar", "movistar.es movistar.com movistarplus.es telefonica.com telefonica.es"),
    _m("Netflix", r"\bnetflix\b", "netflix", "netflix.com"),
    _m("PayPal", r"\bpaypal\b", "paypal", "paypal.com paypal.es"),
    _m("Amazon", r"^amazon(\.es| prime| espana)?$", "amazon", "amazon.es amazon.com amazon.co.uk amazon.de amazon.fr amazon.it amazonaws.com amazon-adsystem.com media-amazon.com ssl-images-amazon.com"),
    _m("Microsoft", r"^microsoft\b|^office ?365\b|^outlook\b", "microsoft office365 microsoftonline", "microsoft.com microsoftonline.com microsoft365.com microsoftstore.com office.com office365.com outlook.com live.com azure.com"),
    _m("Apple", r"^apple\b|^icloud\b", "icloud appleid", "apple.com icloud.com"),
    _m("DHL", r"^dhl\b", "dhl", "dhl.com dhl.es dhl.de"),
    _m("SEUR", r"^seur\b", "seur", "seur.com seur.es seur.net"),
    _m("GLS", r"^gls\b", "gls-spain", "gls-spain.es gls-spain.com gls-group.com gls-group.eu"),
    _m("WhatsApp", r"^whatsapp\b", "whatsapp", "whatsapp.com whatsapp.net wa.me"),
    _m("Vodafone", r"^vodafone\b", "vodafone", "vodafone.es vodafone.com"),
    _m("Mercadona", r"^mercadona\b", "mercadona", "mercadona.es mercadona.com"),
    _m("Wallapop", r"^wallapop\b", "wallapop", "wallapop.com"),
    _m("Facebook", r"^facebook\b", "facebook", "facebook.com facebookmail.com facebook.net meta.com"),
    _m("Instagram", r"^instagram\b", "instagram", "instagram.com cdninstagram.com"),
    _m("Google", r"^google\b|^gmail\b", "", "google.com google.es youtube.com"),
)
# Palabras corrientes (correos.miempresa.es es un servidor de correo): solo cuentan en el dominio que manda, o seguidas de .es o .com.
CORRIENTES = {"correos", "dgt", "sepe", "seur", "dhl", "aeat", "tgss"}
DOBLES = {"gob.es", "com.es", "org.es", "nom.es", "edu.es", "co.uk", "org.uk", "gov.uk", "ac.uk", "com.br", "com.mx", "com.ar", "com.co", "com.pe", "com.au",
          "co.jp", "co.in", "co.nz", "com.tr", "com.cn", "com.ve", "com.ec", "com.uy", "gob.mx", "gob.ar", "gob.cl", "co.za"}
PUBLICO = re.compile(r"(^|\.)(gob\.es|gencat\.cat|euskadi\.eus|xunta\.gal|xunta\.es|juntadeandalucia\.es|gva\.es|comunidad\.madrid|jcyl\.es|europa\.eu)$")
CORREO_GRATIS = {"gmail.com", "googlemail.com", "hotmail.com", "hotmail.es", "outlook.com", "outlook.es", "live.com", "yahoo.com", "yahoo.es", "icloud.com",
                 "gmx.com", "gmx.es", "protonmail.com", "proton.me", "mail.com", "aol.com", "yandex.com", "yandex.ru", "tutanota.com"}
ACORTADORES = {"bit.ly", "tinyurl.com", "t.co", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rebrand.ly", "goo.gl", "acortar.link", "n9.cl", "t.ly", "shorturl.at", "rb.gy", "s.id", "tiny.cc", "v.gd"}
# Pasos intermedios normales en boletines y antivirus de correo.
RODEOS = re.compile(r"(^|\.)(safelinks\.protection\.outlook\.com|urldefense\.(com|proofpoint\.com)|sendgrid\.net|list-manage\.com|mailchi\.mp|mandrillapp\.com|"
                    r"hubspotlinks\.com|hs-sites\.com|exacttarget\.com|sparkpostmail\.com|mailgun\.org|sendinblue\.com|brevo\.com|cmail\d+\.com|createsend\d*\.com|"
                    r"acemlnb?\.com|mimecast\.com|barracudanetworks\.com|awstrack\.me|google\.com)$")
# De dos letras, pero las usa cualquiera: caixabank.co no es «CaixaBank en otro país».
DE_NADIE = {"co", "me", "io", "cc", "tv", "ws", "to", "tk", "ml", "ga", "cf", "gq", "pw", "su", "ru", "cn", "in", "la", "vg", "nu", "st", "sh", "im", "ai"}
PARECIDAS = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ѕ": "s",
                           "ԁ": "d", "ӏ": "l", "ո": "n", "ս": "u", "ɡ": "g", "ı": "i", "ο": "o", "α": "a", "ν": "v", "κ": "k", "τ": "t"})
DOMINIO = re.compile(r"\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})\b", re.I)


@dataclass
class Pistas:
    """Cada pista, con el tipo al que pertenece: dos del mismo tipo cuentan una vez."""
    fuertes: dict[str, list[str]] = field(default_factory=dict)
    flojas: list[str] = field(default_factory=list)
    suplanta: str = ""

    def mete(self, tipo: str, texto: str) -> None:
        if texto not in self.fuertes.setdefault(tipo, []):
            self.fuertes[tipo].append(texto)

    @property
    def textos(self) -> list[str]:
        return [t for lista in self.fuertes.values() for t in lista]


def llano(texto: str) -> str:
    sin = unicodedata.normalize("NFKD", texto).encode("ascii", "ignore").decode("ascii")
    return " ".join(re.sub(r"[^a-z0-9.@ -]+", " ", sin.lower()).split())


def base_de(host: str) -> str:
    """El dominio que manda: en `correos.es.pago.top` es `pago.top`."""
    partes = host.lower().strip(".").split(".")
    n = 3 if ".".join(partes[-2:]) in DOBLES else 2
    return ".".join(partes[-n:])


def legible(host: str) -> str:
    try:
        return host.encode("ascii").decode("idna") if "xn--" in host else host
    except UnicodeError:
        return host


def es_oficial(host: str, marca: Marca | None = None) -> bool:
    if marca:
        return base_de(host) in marca.dominios
    return bool(PUBLICO.search(host)) or any(base_de(host) in m.dominios for m in MARCAS)


def _a_una_letra(a: str, b: str) -> bool:
    """¿Se diferencian en un solo cambio? caixabannk y caixabank."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    return a[i + 1:] == b[i + 1:] or a[i:] == b[i + 1:] or a[i + 1:] == b[i:]


def _de_otro_pais(base: str, marca: Marca) -> bool:
    """correos.cl, amazon.nl o bbva.mx: la misma palabra en otro país, no una imitación."""
    propio, *final = base.split(".")
    return propio in (*marca.fichas, marca.nombre.lower().split()[-1]) and (len(final[-1]) == 2 and (len(final) > 1 or final[-1] not in DE_NADIE) or final == ["com"])


def imita_a(host: str) -> Marca | None:
    """La marca a la que intenta parecerse un dominio que no es suyo."""
    if es_oficial(host):
        return None
    visible = legible(host.lower())
    base = legible(base_de(host))
    limpio = visible.translate(PARECIDAS).replace("rn", "m")
    trozos = set(re.split(r"[.-]", visible)) | set(visible.split("."))
    trozos_limpios = set(re.split(r"[.-]", limpio)) | set(limpio.split("."))
    propio = base.split(".")[0]
    for m in MARCAS:
        if _de_otro_pais(base, m):
            continue
        for f in m.fichas:
            if f in CORRIENTES:
                if f in re.split(r"[.-]", base) or f in re.split(r"[.-]", base.translate(PARECIDAS)) or re.search(rf"(^|[.-]){f}[.-](es|com)[.-]", visible):
                    return m
                continue
            if f in trozos or f in trozos_limpios or len(f) >= 8 and (f in visible or f in limpio):
                return m
            if len(f) >= 7 and _a_una_letra(propio, f):
                return m
    return None


def _ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return bool(re.fullmatch(r"\d{8,10}|0x[0-9a-f]{8}", host))


def _mezcla_alfabetos(host: str) -> bool:
    for parte in legible(host).split("."):
        alfabetos = {unicodedata.name(c, "").split()[0] for c in parte if c.isalpha()}
        if len(alfabetos & {"LATIN", "CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE"}) > 1:
            return True
    return False


def destino(url: str) -> str:
    """Adónde lleva de verdad: quita el rodeo de los antivirus de correo si se puede leer."""
    for _ in range(3):
        try:
            p = urlsplit(url)
        except ValueError:
            return url
        if not re.search(r"(^|\.)(safelinks\.protection\.outlook\.com|google\.com|urldefense\.proofpoint\.com)$", (p.hostname or "").lower()):
            return url
        otra = next((v[0] for k in ("url", "q", "u") if (v := parse_qs(p.query).get(k)) and v[0].startswith(("http://", "https://"))), "")
        if not otra:
            return url
        url = otra
    return url


def mira_enlace(url: str) -> tuple[str, Pistas]:
    """(servidor, pistas) de una dirección, sin visitarla."""
    pistas = Pistas()
    url = destino(url.strip())
    try:
        p = urlsplit(url if "://" in url else "http://" + url)
        host = (p.hostname or "").lower().rstrip(").,;]} ")
    except ValueError:
        pistas.mete("enlace", "La dirección está mal hecha a propósito o por error")
        return "", pistas
    if not host:
        return "", pistas
    if p.scheme not in ("http", "https"):
        return host, pistas
    if "@" in p.netloc:
        antes = p.netloc.rsplit("@", 1)[0]
        pistas.mete("enlace", f"Pone «{antes[:60]}» delante para despistar, pero lleva a {legible(host)}")
    if _ip(host):
        pistas.mete("enlace", f"Lleva a un número ({host}) en vez de a un nombre")
    elif _mezcla_alfabetos(host):
        pistas.mete("enlace", f"Mezcla letras de otros alfabetos para parecer lo que no es: {legible(host)}")
    if marca := imita_a(host):
        pistas.suplanta = marca.nombre
        pistas.mete("imita", f"Usa el nombre de {marca.nombre}, pero su dominio es {legible(base_de(host))}")
    if base_de(host) in ACORTADORES:
        pistas.flojas.append(f"Es una dirección acortada ({host}): no se ve adónde lleva")
    return host, pistas


class _Enlaces(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.enlaces: list[tuple[str, str]] = []
        self.pide_clave = False
        self._abierto: list | None = None

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag in ("a", "area") and a.get("href"):
            self._cierra()
            self._abierto = [a["href"], ""]
        if tag == "input" and a.get("type", "").lower() == "password":
            self.pide_clave = True

    def handle_endtag(self, tag):
        if tag == "a":
            self._cierra()

    def handle_data(self, data):
        if self._abierto:
            self._abierto[1] += data

    def _cierra(self):
        if self._abierto:
            self.enlaces.append((self._abierto[0].strip(), " ".join(self._abierto[1].split())[:300]))
            self._abierto = None


def pide_clave(pagina: str) -> bool:
    return bool(re.search(r"<input\b[^>]*type\s*=\s*[\"']?password", pagina, re.I))


def _texto_cabecera(valor) -> str:
    try:
        return str(email.header.make_header(email.header.decode_header(str(valor or ""))))
    except (LookupError, UnicodeError, ValueError, email.errors.HeaderParseError):
        return str(valor or "")


def _cuerpos(m) -> tuple[str, str]:
    """(texto, html) sin los adjuntos."""
    texto, pagina = "", ""
    for parte in m.walk():
        if parte.is_multipart() or parte.get_filename() or parte.get_content_maintype() != "text":
            continue
        carga = parte.get_payload(decode=True) or b""
        try:
            claro = carga[:4_000_000].decode(parte.get_content_charset() or "utf-8", "replace")
        except LookupError:
            claro = carga[:4_000_000].decode("utf-8", "replace")
        if parte.get_content_subtype() == "html":
            pagina += claro
        else:
            texto += claro
    return texto, pagina


def _mira_remite(m, pistas: Pistas) -> str:
    """Quién dice ser y quién es. Devuelve el servidor desde el que escribe."""
    nombre, direccion = email.utils.parseaddr(_texto_cabecera(m.get("From")))
    host = direccion.rsplit("@", 1)[-1].lower().strip("> ") if "@" in direccion else ""
    if not host:
        return ""
    presentado = llano(nombre)
    lista = bool(m.get("List-Id") or m.get("List-Post"))
    marca = next((x for x in MARCAS if re.search(x.dice, presentado)), None)
    if marca and not es_oficial(host, marca) and not _de_otro_pais(base_de(host), marca) and not lista:
        pistas.suplanta = marca.nombre
        pistas.mete("remite", f"Dice venir de {marca.nombre}, pero lo envía @{legible(host)}")
    elif parecido := imita_a(host):
        pistas.suplanta = parecido.nombre
        pistas.mete("remite", f"Lo envía @{legible(host)}, que imita a {parecido.nombre}")
    ensenado = re.search(r"[\w.+-]+@([\w-]+\.)+[a-z]{2,}", nombre, re.I)
    if ensenado and base_de(ensenado[0].rsplit("@", 1)[1]) != base_de(host) and not lista:
        pistas.mete("remite", f"Enseña la dirección {ensenado[0]}, pero sale de {legible(direccion)}")
    # Lo pone tu servidor de correo al recibirlo. Solo se usa si acusa: un «pass» lo puede escribir cualquiera.
    juicio = " ".join(str(v) for v in m.get_all("Authentication-Results", [])[:2])
    if re.search(r"\bdmarc\s*=\s*fail", juicio, re.I):
        pistas.mete("autenticidad", f"Tu servidor de correo ya avisa: quien lo envía no puede demostrar que es @{legible(base_de(host))}")
    elif re.search(r"\bspf\s*=\s*(fail|softfail)", juicio, re.I) and not re.search(r"\bdkim\s*=\s*pass", juicio, re.I):
        pistas.flojas.append("No supera la comprobación de remitente (SPF)")
    responde = email.utils.parseaddr(_texto_cabecera(m.get("Reply-To")))[1].rsplit("@", 1)[-1].lower()
    if responde in CORREO_GRATIS and base_de(host) not in CORREO_GRATIS and not lista:
        pistas.flojas.append(f"Si contestas, la respuesta va a una cuenta gratuita de {responde}")
    return host


def _mira_enlaces(texto: str, pagina: str, remite: str, pistas: Pistas) -> None:
    lector = _Enlaces()
    try:
        lector.feed(pagina)
        lector.close()
        lector._cierra()
    except (AssertionError, ValueError):
        pass
    enlaces = lector.enlaces + [(u.rstrip(").,;:!?]}*_»”’"), "") for u in re.findall(r"https?://[^\s<>\"'«“‘|\\]{4,2000}", texto)]
    if lector.pide_clave:
        pistas.mete("formulario", "Te pide la contraseña dentro del propio correo")
    for href, visible in dict.fromkeys(enlaces[:2000]):
        if not href.lower().startswith(("http://", "https://")):
            if href.lower().startswith(("data:text/html", "javascript:")):
                pistas.mete("enlace", "Uno de sus enlaces lleva código en vez de una dirección")
            continue
        host, suyas = mira_enlace(href)
        if not host:
            continue
        for tipo, textos in suyas.fuertes.items():
            for t in textos:
                pistas.mete(tipo, "Un enlace: " + t[0].lower() + t[1:])
        pistas.suplanta = pistas.suplanta or suyas.suplanta
        pistas.flojas += [f for f in suyas.flojas if f not in pistas.flojas]
        ensenado = DOMINIO.search(visible) if re.match(r"\s*(https?://|www\.|[\w-]+\.(es|com|org|net|cat|eus|gal|eu)\b)", visible, re.I) else None
        if ensenado and base_de(ensenado[1]) not in (base_de(host), "") and not RODEOS.search(host):
            if base_de(host) == base_de(remite) and "remite" not in pistas.fuertes:
                continue  # una tienda que cuenta los clics en su propio dominio
            if es_oficial(ensenado[1]):
                pistas.mete("enlace", f"Un enlace pone {ensenado[1].lower()}, pero lleva a {legible(base_de(host))}")
            else:
                pistas.flojas.append(f"Un enlace pone {ensenado[1].lower()}, pero lleva a {legible(base_de(host))}")


def mira_correo(datos: bytes) -> tuple[Pistas, str]:
    pistas = Pistas()
    if datos[:5] == b"From ":
        datos = datos.split(b"\n", 1)[-1]
    m = email.message_from_bytes(datos, policy=email.policy.compat32)
    remite = _mira_remite(m, pistas)
    _mira_enlaces(*_cuerpos(m), remite, pistas)
    return pistas, " ".join(_texto_cabecera(m.get("Subject")).split())[:80]


def correo(p: Pieza, datos: bytes) -> None:
    """Un correo, o un buzón entero (mbox) con miles."""
    mensajes = [x for x in re.split(rb"(?m)^(?=From \S+.*\d{4}\r?$)", datos) if x.strip()] if datos[:5] == b"From " else [datos]
    for mensaje in mensajes[:20_000]:
        pistas, asunto = mira_correo(mensaje)
        _juzga(p, pistas, f"En «{asunto or 'sin asunto'}». " if len(mensajes) > 1 else "")
    if len(mensajes) > 20_000:
        p.falla("El buzón tiene demasiados correos: solo se han mirado los primeros 20.000")


def _juzga(p: Pieza, pistas: Pistas, donde: str) -> None:
    tipos = set(pistas.fuertes)
    if not tipos:
        for t in pistas.flojas[:3]:
            p.ve(NOTA, donde + t, "pista")
        return
    otras = tipos & {"autenticidad", "enlace", "formulario"}
    seguro = "remite" in tipos and otras or "imita" in tipos and otras or len(otras) > 1
    quien = f"Suplanta a {pistas.suplanta}" if pistas.suplanta else "Quiere engañarte"
    if seguro:
        p.ve(ROJO, donde + quien, "suplantacion")
    for t in pistas.textos[:6]:
        p.ve(ROJO if seguro else NARANJA, donde + t, "suplantacion")
    for t in pistas.flojas[:3]:
        p.ve(NARANJA, donde + t, "suplantacion")
