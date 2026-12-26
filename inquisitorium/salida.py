"""Lo que se ve: en el terminal, en JSON y en una página para enseñar."""
from __future__ import annotations

import html
import json
import os
import sys
from collections import Counter
from datetime import datetime

from . import PROYECTO, __version__
from .modelo import NARANJA, NOTA, ROJO, Pieza
from .tipos import CONTENEDORES
from .veredicto import FIRMAS, PROPIAS, a_solas, cadena, enganosos, es_engano

COLOR = {"verde": "42;30", "naranja": "43;30", "rojo": "41;97"}
# Dónde se avisa a cada motor de que se ha equivocado.
CORRIGE = {"ClamAV": "https://www.clamav.net/reports/fp", "YARA": "https://github.com/YARAHQ/yara-forge/issues"}
TINTA = {"verde": "32", "naranja": "33", "rojo": "31"}


class Pintor:
    def __init__(self, activo: bool):
        self.activo = activo

    def __call__(self, texto: str, codigo: str) -> str:
        return f"\x1b[{codigo}m{texto}\x1b[0m" if self.activo else texto


def con_color(flujo) -> bool:
    return flujo.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"


def medida(n: int) -> str:
    for unidad in ("bytes", "KB", "MB", "GB"):
        if n < 1024 or unidad == "GB":
            return f"{n:.0f} {unidad}" if unidad == "bytes" or n >= 100 else f"{n:.1f} {unidad}".replace(".", ",")
        n /= 1024
    return ""


def camino(piezas: list[Pieza], p: Pieza) -> str:
    return " › ".join(x.nombre for x in cadena(piezas, p))


def _cuenta(r: dict) -> str:
    piezas = r["piezas"]
    dados = sum(p.padre is None for p in piezas)
    dentro = len(piezas) - dados
    hondo = max((p.nivel for p in piezas), default=0)
    texto = f"{dados} archivo" + ("s" if dados != 1 else "")
    if dentro:
        texto += f" y {dentro} que llevaba{'n' if dados != 1 else ''} dentro, hasta {hondo} nivel" + ("es" if hondo != 1 else "")
    return texto


def _agrupa(piezas: list[Pieza], todas: list[Pieza], nivel: int) -> list[tuple[str, list[str], str]]:
    """Las copias idénticas se cuentan una vez."""
    vistos: dict[str, tuple[str, list[str], str, list[int]]] = {}
    for p in piezas:
        motivos = [f"{s.texto}" + (f"  [{s.motor}]" if s.motor != "inquisitorium" else "") for s in sorted(p.senales, key=lambda s: -s.nivel) if s.nivel >= min(nivel, NARANJA)]
        clave = p.sha256 + "|".join(motivos)
        if clave in vistos:
            vistos[clave][3][0] += 1
        else:
            abiertas = [f"Iba cerrado con la contraseña «{x.clave}»" for x in cadena(todas, p) if x.clave]
            vistos[clave] = (camino(todas, p), motivos + abiertas, p.sha256, [1])
    return [(c + (f"  (y {n[0] - 1} copia{'s' if n[0] > 2 else ''} más)" if n[0] > 1 else ""), m, h) for c, m, h, n in vistos.values()]


def terminal(r: dict, flujo=None, todo: bool = False) -> None:
    flujo = flujo or sys.stdout
    pinta = Pintor(con_color(flujo))
    di = lambda *x: print(*x, file=flujo)
    corte = 10**9 if todo else 15
    di()
    di(pinta(f"  INQUISITORIUM {r['color'].upper()}  ", "1;" + COLOR[r["color"]]) + "  " + pinta(r["titulo"], "1"))
    di()
    for titulo, piezas, nivel, color in _grupos(r):
        grupo = _agrupa(piezas, r["piezas"], nivel)
        if grupo:
            di(pinta(titulo, "1;" + TINTA[color]))
        for ruta, motivos, suma in grupo[:corte]:
            di("  " + pinta(ruta, "1"))
            for m in motivos[:6]:
                di(f"    {m}")
            if len(motivos) > 6:
                di(f"    y {len(motivos) - 6} motivos más")
            di(pinta(f"    {suma}", "2"))
        if len(grupo) > corte:
            di(f"  … y {len(grupo) - corte} más (con --todo salen todos)")
        if grupo:
            di()
    if r["ciegos"] or r["pegas"]:
        di(pinta("Lo que no se ha podido mirar", "1;33"))
        for pega in r["pegas"]:
            di(f"  {pega}")
        for p in r["ciegos"][:corte]:
            di(f"  {camino(r['piezas'], p)}: {'; '.join(p.fallos)}")
        if len(r["ciegos"]) > corte:
            di(f"  … y {len(r['ciegos']) - corte} más (con --todo salen todos)")
        di()
    # Las notas no cambian el color. Que un documento lleve macros se dice siempre.
    notas = [p for p in r["notas"] if todo or any("macro" in s.texto or s.regla == "permisos" for s in p.senales if s.nivel == NOTA)][:corte]
    if notas:
        di(pinta("Para que lo sepas", "1"))
        for p in notas:
            di(f"  {camino(r['piezas'], p)}: {'; '.join(s.texto for s in p.senales if s.nivel == NOTA)}")
        di()
    if dudas := falsa_alarma(r):
        di(pinta(PREGUNTA, "1"))
        for d in dudas:
            di(f"  {d}")
        di()
    if consejos := que_hacer(r):
        di(pinta("Qué hacer ahora", "1"))
        for c in consejos:
            di(f"  {c}")
        di()
    di(f"Revisados {_cuenta(r)}")
    di(f"Tamaño: {medida(sum(p.tam for p in r['piezas'] if p.padre is None))}")
    di(f"Tiempo: {str(r['segundos']).replace('.', ',')} s")
    di("Motores: " + ", ".join([_motor(m) for m in r["motores"]] + ["señales propias"]) + ("" if r["celda"] else "  " + pinta("SIN CELDA", "1;33")))
    for linea in r.get("consulta", []):
        di(f"Consulta: {linea}")
    if raros := _desconocidos(r["piezas"]):
        di(f"Formatos que no conozco (pasados por los motores tal cual): {raros}")
    if r["color"] == "verde":
        di(pinta("Verde no es una garantía: un virus nuevo puede no estar en ninguna lista.", "2"))


def _grupos(r: dict) -> list[tuple[str, list[Pieza], int, str]]:
    malos = [p for p in r["malos"] if not es_engano(p)]
    solos = {p.id: a_solas(r["quien"].get(p.id, set())) for p in malos}
    conducta = {p.id for p in malos if r["quien"].get(p.id) == {PROPIAS}}
    return [("Malicioso", [p for p in malos if not solos[p.id] and p.id not in conducta], ROJO, "rojo"),
            ("Malicioso por lo que hace", [p for p in malos if p.id in conducta], ROJO, "rojo"),
            *((f"Malicioso según {m}", [p for p in malos if solos[p.id] == m], ROJO, "rojo") for m in FIRMAS),
            ("Engañoso", [p for p in r["malos"] if es_engano(p)], ROJO, "rojo"),
            ("Sospechoso", r["raros"], NARANJA, "naranja")]


PREGUNTA = "¿Y si es una falsa alarma?"


def _solos(r: dict) -> dict[str, list[Pieza]]:
    """motor -> lo que marca él y nadie más confirma."""
    salida: dict[str, list[Pieza]] = {}
    for p in r["malos"]:
        if motor := a_solas(r["quien"].get(p.id, set())):
            salida.setdefault(motor, []).append(p)
    return salida


def _solo_el_envoltorio(r: dict, p: Pieza) -> bool:
    """El motor señala el comprimido, pero se ha abierto entero y no señala nada de lo de dentro."""
    if p.tipo not in CONTENEDORES or not p.hijos or p.fallos:
        return False
    dentro = {p.id}
    for x in r["piezas"]:
        if x.padre in dentro:
            dentro.add(x.id)
            if x.fallos or x.id in r["quien"]:
                return False
    return True


def falsa_alarma(r: dict) -> list[str]:
    """Qué se sabe a favor y en contra cuando acusa un motor y nadie más lo confirma. No absuelve: ayuda a comprobarlo."""
    dudas: list[str] = []
    for motor, piezas in _solos(r).items():
        otro = next(m for m in FIRMAS if m != motor)
        varios = len({p.sha256 for p in piezas}) > 1
        if otro in r["sin_mirar"] or any(otro in f for p in piezas for f in p.fallos):
            dudas.append(f"Puede ser: solo lo dice {motor}, y {otro} no ha podido mirarlo. No hay segunda opinión.")
        else:
            dudas.append(f"Puede ser: solo lo dice {motor}. {otro} y las señales propias también lo han mirado y no lo confirman, pero eso no prueba que sea inofensivo.")
        for p in piezas[:3]:
            if _solo_el_envoltorio(r, p):
                dudas.append(f"Marca {p.nombre} como conjunto. Mirado por separado, no marca nada de lo que lleva dentro.")
        fuera = list(dict.fromkeys(s.texto for p in piezas for s in p.senales if s.motor == "VirusTotal"))
        if fuera:
            dudas += [f"{t}." for t in fuera[:3]]
        else:
            donde = "https://www.virustotal.com/gui/home/search" if varios else f"https://www.virustotal.com/gui/file/{piezas[0].sha256}"
            dudas.append(f"Otra opinión, sin enviar {'los archivos: busca sus huellas' if varios else 'el archivo: busca su huella'} en {donde}")
        if enganosos(r["piezas"]) & {p.id for p in piezas}:
            dudas.append("El engaño no es una falsa alarma: un archivo normal no esconde lo que es.")
        if motor == "ClamAV" and all(s.regla.endswith(".UNOFFICIAL") for p in piezas for s in p.senales if s.motor == motor and s.nivel == ROJO):
            dudas.append("Si confirmas que es inofensivo, avisa a quien mantiene esa firma: no es de las oficiales de ClamAV.")
        else:
            dudas.append(f"Si confirmas que es inofensivo, avisa a {motor} para que lo corrija{' (te pedirá el archivo: no lo envíes si lleva datos tuyos)' if motor == 'ClamAV' else ''}: {CORRIGE[motor]}")
    return dudas


def que_hacer(r: dict) -> list[str]:
    reglas = {s.regla for p in r["malos"] + r["raros"] for s in p.senales if s.nivel >= NARANJA}
    if r["color"] == "verde" or not reglas or any("eicar" in x.lower() for x in reglas):
        return []
    consejos = []
    if "suplantacion" in reglas:
        consejos += ["Entra por tu cuenta en la web o la app de siempre: nunca desde el correo.", "Si has dado datos del banco, llama ya a tu banco. Si has puesto una contraseña, cámbiala."]
    if r["malos"] and reglas - {"suplantacion"}:
        if _solos(r) and not any(len(q) > 1 or not a_solas(q) for q in r["quien"].values()):
            consejos += ["Si no lo esperabas, bórralo sin abrirlo.", "Si es tuyo o te hace falta, no lo abras ni lo borres hasta comprobarlo."]
        else:
            consejos.append("Si no lo has abierto, bórralo.")
        consejos += ["Si lo has abierto, quita la conexión a ese equipo y cambia tus contraseñas desde otro."]
    elif not consejos:
        consejos.append("Pregunta a quien te lo mandó, por otro medio, si de verdad es suyo.")
    return consejos + ["Si dudas, el 017 de INCIBE te ayuda gratis, todos los días de 8 a 23."]


def _motor(m) -> str:
    if not m.listo:
        return f"{m.nombre} sin usar"
    return f"{m.nombre} del {datetime.fromisoformat(m.fecha):%d/%m/%Y}" + (f" ({m.detalle})" if m.detalle else "")


def _desconocidos(piezas: list[Pieza]) -> str:
    cuenta = Counter((p.nombre.rsplit(".", 1)[-1].lower()[:12] if "." in p.nombre.rsplit("/", 1)[-1] else "sin extensión") for p in piezas if p.tipo == "datos")
    return ", ".join(f"{n} {e}" for e, n in cuenta.most_common(6)) + ("…" if len(cuenta) > 6 else "")


def en_json(r: dict) -> str:
    def pieza(p: Pieza) -> dict:
        return {"ruta": [x.nombre for x in cadena(r["piezas"], p)], "sha256": p.sha256, "tipo": p.tipo, "bytes": p.tam,
                **({"acusan": sorted(r["quien"][p.id])} if p.id in r["quien"] else {}),
                "motivos": [{"nivel": {ROJO: "rojo", NARANJA: "naranja", NOTA: "nota"}[s.nivel], "motor": s.motor, "regla": s.regla, "texto": s.texto} for s in p.senales],
                "sin_mirar": p.fallos}
    return json.dumps({
        "version": __version__, "fecha": datetime.now().astimezone().isoformat(timespec="seconds"), "resultado": r["color"], "titulo": r["titulo"], "sin_confirmar": bool(_solos(r)), "falsa_alarma": falsa_alarma(r),
        "archivos": len(r["piezas"]), "segundos": r["segundos"], "celda": r["celda"],
        "motores": [{"nombre": m.nombre, "listo": m.listo, "fecha": m.fecha, "problema": m.problema} for m in r["motores"]],
        "malicioso": [pieza(p) for p in r["malos"]], "sospechoso": [pieza(p) for p in r["raros"]], "sin_mirar": r["pegas"] + [" › ".join(pieza(p)["ruta"]) + ": " + "; ".join(p.fallos) for p in r["ciegos"]],
        "consulta": r.get("consulta", []),
    }, ensure_ascii=False, indent=2)


def _en_arbol(piezas: list[Pieza]) -> list[Pieza]:
    """Cada archivo, seguido de lo que lleva dentro."""
    hijas: dict[int | None, list[Pieza]] = {}
    for p in piezas:
        hijas.setdefault(p.padre, []).append(p)
    salida, pila = [], hijas.get(None, [])[::-1]
    while pila:
        p = pila.pop()
        salida.append(p)
        pila += hijas.get(p.id, [])[::-1]
    return salida


def en_html(r: dict) -> str:
    e = html.escape
    tono = {"verde": "#1f7a4d", "naranja": "#b45309", "rojo": "#b3261e"}[r["color"]]

    def lista(titulo: str, piezas: list[Pieza], nivel: int) -> str:
        grupo = _agrupa(piezas, r["piezas"], nivel)
        if not grupo:
            return ""
        filas = "".join(f"<li><p class=ruta>{e(ruta)}</p><ul>{''.join(f'<li>{e(m)}</li>' for m in motivos)}</ul><p class=suma>{e(suma)}</p></li>" for ruta, motivos, suma in grupo[:500])
        return f"<h2>{titulo}</h2><ol class=piezas>{filas}</ol>"

    ciego = "".join(f"<li>{e(x)}</li>" for x in [*r["pegas"], *(f"{camino(r['piezas'], p)}: {'; '.join(p.fallos)}" for p in r["ciegos"][:500])])
    dados = ", ".join(p.nombre for p in r["piezas"] if p.padre is None and p.nivel == 0)
    dentro = "".join(f"<tr><td>{'&nbsp;' * 4 * p.nivel}{e(p.nombre)}</td><td>{e(p.tipo)}</td><td class=n>{medida(p.tam)}</td></tr>" for p in _en_arbol(r["piezas"])[:2000])
    return f"""<!doctype html>
<html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Inquisitorium ({r['color']})</title><style>
:root{{color-scheme:light dark;--t:{tono};--f:#fbfaf7;--x:#1d1d1b;--s:#66645e;--l:#dcd9d0}}
@media(prefers-color-scheme:dark){{:root{{--f:#161614;--x:#ecebe6;--s:#a19e95;--l:#34332f}}}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--f);color:var(--x);font:16px/1.55 system-ui,sans-serif}}
header{{background:var(--t);color:#fff;padding:40px 20px}}main,header>div{{max-width:860px;margin:auto}}main{{padding:8px 0 60px}}main{{width:calc(100% - 40px)}}
h1{{margin:0;font-size:clamp(30px,6vw,46px);line-height:1.1;letter-spacing:-.01em}}header p{{margin:10px 0 0;font-size:18px}}h2{{margin:36px 0 8px;font-size:20px}}
.piezas{{list-style:none;margin:0;padding:0}}.piezas>li{{border-top:1px solid var(--l);padding:14px 0}}.piezas ul,.ciego{{margin:6px 0;padding-left:20px}}
.ruta{{margin:0;font-weight:600;overflow-wrap:anywhere}}li{{overflow-wrap:anywhere}}.suma{{margin:0;color:var(--s);font:12px ui-monospace,monospace;overflow-wrap:anywhere}}
.pie{{color:var(--s);margin-top:36px;border-top:1px solid var(--l);padding-top:14px;font-size:14px}}details{{margin-top:32px}}summary{{cursor:pointer;font-weight:600}}
.tabla{{overflow-x:auto}}table{{border-collapse:collapse;width:100%;font-size:14px;margin-top:10px}}td{{border-top:1px solid var(--l);padding:5px 8px 5px 0}}.n{{text-align:right;white-space:nowrap}}a{{color:inherit}}
</style></head><body><header><div><h1>Inquisitorium ({r['color']})</h1><p>{e(r['titulo'])}</p></div></header><main>
{''.join(lista(titulo, piezas, nivel) for titulo, piezas, nivel, _ in _grupos(r))}
{f'<h2>{PREGUNTA}</h2><ul class=ciego>' + ''.join(f'<li>{e(d)}</li>' for d in falsa_alarma(r)) + '</ul>' if falsa_alarma(r) else ''}
{'<h2>Qué hacer ahora</h2><ul class=ciego>' + ''.join(f'<li>{e(c)}</li>' for c in que_hacer(r)) + '</ul>' if que_hacer(r) else ''}
{f'<h2>Lo que no se ha podido mirar</h2><ul class=ciego>{ciego}</ul>' if ciego else ''}
<details><summary>Todo lo que se ha abierto ({len(r['piezas'])})</summary><div class=tabla><table>{dentro}</table></div></details>
<p class=pie>{e(dados[:300])}<br>Mirados {e(_cuenta(r))} el {datetime.now():%d/%m/%Y a las %H:%M}. Motores: {e(', '.join(_motor(m) for m in r['motores']))} y señales propias.<br>
{'Verde no es una garantía: un virus nuevo puede no estar en ninguna lista. ' if r['color'] == 'verde' else ''}<a href="{PROYECTO}">Inquisitorium {__version__}</a></p>
</main></body></html>
"""
