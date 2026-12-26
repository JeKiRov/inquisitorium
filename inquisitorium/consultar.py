"""Pregunta fuera por la huella de cada archivo. Solo sale la huella (SHA-256): el archivo, nunca."""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

from .modelo import NARANJA, NOTA, ROJO, Pieza
from .tipos import CONTENEDORES, EJECUTABLES, SCRIPTS

BAZAAR = "https://mb-api.abuse.ch/api/v1/"
VIRUSTOTAL = "https://www.virustotal.com/api/v3/files/"
MAXIMO = {"MalwareBazaar": 200, "VirusTotal": 20}


def interesantes(piezas: list[Pieza]) -> list[Pieza]:
    """Primero lo que ya está acusado, para tener otra opinión. Después lo que se ejecuta, luego lo que has dado y los documentos; las fotos y textos, no."""
    def orden(p: Pieza) -> int:
        if any(s.nivel >= NARANJA for s in p.senales):
            return -1
        if p.tipo in EJECUTABLES:
            return 0
        if p.nivel == 0:
            return 1
        if p.tipo in SCRIPTS or p.tipo == "lnk":
            return 2
        return 3 if p.tipo in CONTENEDORES else 9
    return sorted((p for p in piezas if p.repetida is None and p.sha256 and p.tam and orden(p) < 9), key=lambda p: (orden(p), p.id))


def _pide(peticion) -> dict | None:
    try:
        with urllib.request.urlopen(peticion, timeout=20) as r:
            return json.loads(r.read(2 << 20))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise


def _bazaar(p: Pieza, clave: str) -> None:
    cuerpo = urllib.parse.urlencode({"query": "get_info", "hash": p.sha256}).encode()
    r = _pide(urllib.request.Request(BAZAAR, cuerpo, {"Auth-Key": clave, "User-Agent": "inquisitorium"}))
    if r and r.get("query_status") == "ok" and r.get("data"):
        familia = str(r["data"][0].get("signature") or "sin familia")[:60]
        p.ve(ROJO, f"Está en la colección de virus de MalwareBazaar ({familia})", "bazaar", "MalwareBazaar")
    elif r and r.get("query_status") not in ("hash_not_found", "ok"):
        raise ValueError(str(r.get("query_status"))[:60])


def _virustotal(p: Pieza, clave: str) -> None:
    r = _pide(urllib.request.Request(VIRUSTOTAL + p.sha256, headers={"x-apikey": clave, "User-Agent": "inquisitorium"}))
    if not r:
        p.ve(NOTA, "VirusTotal no lo ha visto nunca", "virustotal-nuevo", "VirusTotal")
    else:
        cuenta = r["data"]["attributes"]["last_analysis_stats"]
        malos, total = int(cuenta.get("malicious", 0)), sum(int(cuenta.get(k, 0)) for k in ("malicious", "suspicious", "undetected", "harmless"))
        if not malos:
            p.ve(NOTA, f"Ninguno de los {total} antivirus de VirusTotal lo marca", "virustotal-limpio", "VirusTotal")
        else:
            p.ve(ROJO if malos >= 5 else NARANJA, f"{malos} de {total} antivirus de VirusTotal lo marcan", "virustotal", "VirusTotal")


def consultar(piezas: list[Pieza], di=lambda *_: None, duerme=time.sleep) -> list[str]:
    """Devuelve lo que hay que contar de la consulta. No cambia un verde a peor por falta de red."""
    lista, dicho = interesantes(piezas), []
    for nombre, variable, pregunta, pausa in (("MalwareBazaar", "MALWAREBAZAAR_CLAVE", _bazaar, 0.0), ("VirusTotal", "VIRUSTOTAL_CLAVE", _virustotal, 15.5)):
        clave = os.environ.get(variable, "").strip()
        if not clave:
            dicho.append(f"{nombre}: falta la clave gratuita en la variable {variable}")
            continue
        turno, hechas = lista[:MAXIMO[nombre]], 0
        try:
            for p in turno:
                if hechas and pausa:
                    duerme(pausa)
                pregunta(p, clave)
                hechas += 1
                di(nombre, hechas)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            dicho.append(f"{nombre}: ha dejado de contestar ({str(exc)[:80] or type(exc).__name__})")
        dicho.append(f"{nombre}: {hechas} huellas consultadas de {len(lista)}")
    return dicho
