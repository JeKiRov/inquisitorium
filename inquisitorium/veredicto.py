"""El semáforo. Verde es una promesa, así que tiene que ganárselo."""
from __future__ import annotations

from .modelo import NARANJA, NOTA, ROJO, Pieza

VERDE, NARANJA_, ROJO_ = "verde", "naranja", "rojo"
# Rojos que son un engaño demostrado, no un programa malicioso demostrado.
DISFRAZ = {"doble-extension", "nombre-girado", "nombre-espacios"}
SUPLANTA = {"suplantacion"}
# Motores que comparan con una lista de firmas. Uno solo se puede equivocar: hay que decir quién acusa.
FIRMAS = ("ClamAV", "YARA")
PROPIAS = "inquisitorium"


def es_engano(p: Pieza) -> bool:
    return all(s.regla in DISFRAZ | SUPLANTA for s in p.senales if s.nivel == ROJO)


def _acusan(p: Pieza) -> set[str]:
    """Quién dice que es malicioso. Un disfraz es un engaño, no una acusación de malware."""
    return {s.motor for s in p.senales if s.nivel == ROJO and s.regla not in DISFRAZ | SUPLANTA and "eicar" not in s.regla.lower()}


def en_cadena(piezas: list[Pieza], mira) -> dict[int, set[str]]:
    """Lo que `mira` ve en cada archivo, sumado a lo que ve en lo que lo envuelve y en lo que lleva dentro."""
    propios = {p.id: mira(p) for p in piezas}
    abajo, arriba = {i: set(q) for i, q in propios.items()}, {}
    for p in reversed(piezas):  # los hijos van siempre después de su padre
        if p.padre is not None:
            abajo[p.padre] |= abajo[p.id]
    for p in piezas:
        arriba[p.id] = propios[p.id] | (arriba[p.padre] if p.padre is not None else set())
    return {i: abajo[i] | arriba[i] for i in propios}


def acusadores(piezas: list[Pieza]) -> dict[int, set[str]]:
    """Por cada archivo acusado, todos los que lo acusan a él, a lo que lo envuelve o a lo que lleva dentro."""
    todos = en_cadena(piezas, _acusan)
    return {p.id: todos[p.id] for p in piezas if _acusan(p)}


def enganosos(piezas: list[Pieza]) -> set[int]:
    """Los que van disfrazados, o dentro de algo que engaña."""
    todos = en_cadena(piezas, lambda p: {s.regla for s in p.senales if s.nivel == ROJO and s.regla in DISFRAZ | SUPLANTA})
    return {i for i, q in todos.items() if q}


def a_solas(quien: set[str]) -> str:
    """El motor que acusa sin que nadie más lo confirme, o nada. Es donde caben las falsas alarmas."""
    return next(iter(quien)) if len(quien) == 1 and quien <= set(FIRMAS) else ""


def nombres(quien: set[str]) -> str:
    lista = sorted(quien - {PROPIAS}) + (["las señales propias"] if PROPIAS in quien else [])
    return " y ".join([", ".join(lista[:-1]), lista[-1]] if len(lista) > 1 else lista)


def _titulo_malicioso(reglas: set[str], quien: dict[int, set[str]], sin_mirar: bool) -> str:
    if juntos := next((q for q in quien.values() if len(q) > 1), None):
        return f"No lo abras. {nombres(juntos)[0].upper() + nombres(juntos)[1:]} coinciden en que es malicioso."
    solos = {a_solas(q) for q in quien.values()}
    if "" in solos:
        fuera = any(q & {"MalwareBazaar", "VirusTotal"} for q in quien.values())
        return "No lo abras. Es un virus conocido." if fuera else "No lo abras. Hace cosas propias de un programa malicioso."
    if len(solos) > 1:
        return f"No lo abras. {nombres(solos)} marcan archivos distintos como maliciosos."
    motor = solos.pop()
    if reglas & SUPLANTA:
        return f"Es un engaño, y {motor} dice que lleva algo malicioso. No abras nada."
    if reglas & DISFRAZ:
        return f"No lo abras. Es un programa disfrazado, y {motor} dice que es malicioso."
    return f"No lo abras sin comprobarlo. {motor} dice que es malicioso{'' if sin_mirar else ', y es el único'}."


def _titulo_rojo(malos: list[Pieza], quien: dict[int, set[str]], sin_mirar: bool) -> str:
    reglas = {s.regla for p in malos for s in p.senales if s.nivel == ROJO}
    if reglas == {"eicar"} or reglas <= {"eicar"} | {r for r in reglas if "eicar" in r.lower()}:
        return "Es la prueba de los antivirus (EICAR), y ha funcionado. No hace daño."
    if reglas <= SUPLANTA:
        return "Es un engaño. No contestes ni pulses sus enlaces."
    if reglas <= DISFRAZ:
        return "No lo abras. Es un programa que se hace pasar por otra cosa."
    if reglas <= DISFRAZ | SUPLANTA:
        return "Es un engaño y trae un programa disfrazado. No abras nada."
    return _titulo_malicioso(reglas, quien, sin_mirar)


def cadena(piezas: list[Pieza], p: Pieza) -> list[Pieza]:
    """De fuera a dentro: el comprimido, lo que llevaba, lo que llevaba eso…"""
    camino = [p]
    while camino[0].padre is not None:
        camino.insert(0, piezas[camino[0].padre])
    return camino


def _calla_envoltorios(piezas: list[Pieza]) -> None:
    """Si el motor señala el ZIP por lo que lleva dentro, el culpable es lo de dentro."""
    dentro: dict[int, dict[str, int]] = {}  # regla -> lo más grave que ha dicho de algo de dentro
    for p in reversed(piezas):
        de_hijos = dentro.get(p.id, {})
        todas = [(s.regla, s.nivel) for s in p.senales if s.regla and s.motor != PROPIAS] + list(de_hijos.items())
        p.senales = [s for s in p.senales if s.motor == PROPIAS or s.nivel > de_hijos.get(s.regla, 0)]
        if p.padre is not None:
            arriba = dentro.setdefault(p.padre, {})
            for regla, nivel in todas:
                arriba[regla] = max(nivel, arriba.get(regla, 0))


def juzgar(r: dict) -> dict:
    """Añade a la respuesta el color, los motivos y lo que ha quedado sin mirar."""
    piezas: list[Pieza] = r["piezas"]
    _calla_envoltorios(piezas)
    malos = [p for p in piezas if any(s.nivel == ROJO for s in p.senales)]
    raros = [p for p in piezas if any(s.nivel == NARANJA for s in p.senales) and not any(s.nivel == ROJO for s in p.senales)]
    ciegos = [p for p in piezas if p.fallos]
    pegas = [f"{m.nombre}: {m.problema}" for m in r["motores"] if m.problema]
    pegas += [f"{k}: {v}" for k, v in r["problemas"].items()]
    if r["parado"]:
        pegas.append(f"{r['parado']}: no se ha mirado todo")
    if not piezas:
        pegas.append("No había ningún archivo que mirar")
    quien = acusadores(piezas)
    # Si el otro motor no ha trabajado, su silencio no dice nada.
    sin_mirar = {m.nombre for m in r["motores"] if not m.listo} | set(r["problemas"])
    if malos:
        color, titulo = ROJO_, _titulo_rojo(malos, quien, bool(sin_mirar & set(FIRMAS)))
    elif raros:
        color, titulo = NARANJA_, "Sospechoso. No lo abras sin comprobarlo."
    elif ciegos or pegas:
        color, titulo = NARANJA_, "No puedo decir que esté limpio: hay cosas que no se han podido mirar."
    else:
        color, titulo = VERDE, "Nada que declarar. Se ha mirado todo y no se ha encontrado nada."
    notas = [p for p in piezas if any(s.nivel == NOTA for s in p.senales)]
    return {**r, "color": color, "titulo": titulo, "malos": malos, "raros": raros, "ciegos": ciegos, "pegas": pegas, "notas": notas, "quien": quien, "sin_mirar": sin_mirar}


def codigo(color: str) -> int:
    return {VERDE: 0, NARANJA_: 1, ROJO_: 2}[color]
