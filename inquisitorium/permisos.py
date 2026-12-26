"""Qué puede hacer una app de Android o una extensión de navegador con lo tuyo, antes de instalarla."""
from __future__ import annotations

import json
import struct

from .modelo import NARANJA, NOTA, Pieza

ANDROID = {
    "READ_SMS": "leer tus SMS", "RECEIVE_SMS": "leer los SMS que te lleguen", "SEND_SMS": "enviar SMS", "READ_CONTACTS": "ver tus contactos",
    "READ_CALL_LOG": "ver tus llamadas", "PROCESS_OUTGOING_CALLS": "ver a quién llamas", "RECORD_AUDIO": "usar el micrófono", "CAMERA": "usar la cámara",
    "ACCESS_FINE_LOCATION": "saber dónde estás", "ACCESS_BACKGROUND_LOCATION": "saber dónde estás aunque no la uses", "READ_EXTERNAL_STORAGE": "ver tus archivos",
    "MANAGE_EXTERNAL_STORAGE": "ver y cambiar todos tus archivos", "READ_MEDIA_IMAGES": "ver tus fotos", "SYSTEM_ALERT_WINDOW": "poner ventanas encima de otras apps",
    "REQUEST_INSTALL_PACKAGES": "instalar otras apps", "BIND_ACCESSIBILITY_SERVICE": "ver y tocar lo que hay en la pantalla", "BIND_DEVICE_ADMIN": "administrar el teléfono",
    "BIND_NOTIFICATION_LISTENER_SERVICE": "leer tus notificaciones", "QUERY_ALL_PACKAGES": "ver qué apps tienes", "READ_CALENDAR": "ver tu calendario",
    "GET_ACCOUNTS": "ver tus cuentas", "BODY_SENSORS": "leer tus datos de salud",
}
SMS = {"READ_SMS", "RECEIVE_SMS"}


def textos_axml(d: bytes) -> list[str]:
    """Los textos del AndroidManifest.xml, que va en binario: una tabla y las posiciones de cada uno."""
    try:
        if struct.unpack_from("<HH", d) != (3, 8) or struct.unpack_from("<H", d, 8)[0] != 1:
            return []
        cuantos, _, marcas, inicio = struct.unpack_from("<IIII", d, 16)
        utf8, salida = bool(marcas & 0x100), []
        for i in range(min(cuantos, 50_000)):
            j = 8 + inicio + struct.unpack_from("<I", d, 36 + 4 * i)[0]
            if utf8:
                j += 2 if d[j] & 0x80 else 1
                largo = (d[j] & 0x7F) << 8 | d[j + 1] if d[j] & 0x80 else d[j]
                j += 2 if d[j] & 0x80 else 1
                salida.append(d[j:j + largo].decode("utf-8", "replace"))
            else:
                largo = struct.unpack_from("<H", d, j)[0]
                j += 2
                if largo & 0x8000:
                    largo = (largo & 0x7FFF) << 16 | struct.unpack_from("<H", d, j)[0]
                    j += 2
                salida.append(d[j:j + 2 * largo].decode("utf-16-le", "replace"))
        return salida
    except (struct.error, IndexError):
        return []


def android(p: Pieza, datos: bytes) -> None:
    textos = textos_axml(datos)
    if not textos:
        p.falla("No se ha podido leer qué permisos pide la app")
        return
    pide = {t.rsplit(".", 1)[-1] for t in textos if t.startswith("android.permission.")} & ANDROID.keys()
    if pide:
        p.ve(NOTA, "La app puede " + ", ".join(ANDROID[x] for x in ANDROID if x in pide), "permisos")
    if pide & SMS and "BIND_ACCESSIBILITY_SERVICE" in pide and pide & {"SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES", "BIND_DEVICE_ADMIN"}:
        p.ve(NARANJA, "Pide a la vez leer tus SMS, controlar la pantalla y taparla o instalar apps: es lo que hacen los troyanos que roban cuentas del banco", "permisos-de-troyano")


def extension(p: Pieza, texto: str) -> bool:
    """`manifest.json` de Chrome, Edge o Firefox. Devuelve si lo era."""
    try:
        m = json.loads(texto.lstrip("\ufeff"))
    except (ValueError, RecursionError):
        return False
    if not isinstance(m, dict) or m.get("manifest_version") not in (2, 3):
        return False
    pide = {str(x) for clave in ("permissions", "host_permissions", "optional_permissions") for x in (m.get(clave) if isinstance(m.get(clave), list) else [])}
    guiones = {str(x) for c in (m.get("content_scripts") if isinstance(m.get("content_scripts"), list) else []) if isinstance(c, dict) for x in (c.get("matches") if isinstance(c.get("matches"), list) else [])}
    todas = any(x in ("<all_urls>", "*://*/*", "https://*/*", "http://*/*") for x in pide | guiones)
    puede = [t for clave, t in (("cookies", "leer tus cookies, que sirven para entrar en tus cuentas"), ("history", "ver tu historial"), ("clipboardRead", "leer lo que copias"),
                                ("nativeMessaging", "hablar con programas de tu equipo"), ("proxy", "desviar tu conexión"), ("debugger", "controlar el navegador"),
                                ("management", "manejar tus otras extensiones"), ("tabs", "ver qué pestañas tienes abiertas")) if clave in pide]
    if todas:
        puede.insert(0, "leer y cambiar todo lo que ves en cualquier web")
    if puede:
        p.ve(NOTA, "La extensión puede " + ", ".join(puede), "permisos")
    return True
