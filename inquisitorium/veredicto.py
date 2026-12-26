"""El semáforo. Verde es una promesa, así que tiene que ganárselo."""
from __future__ import annotations

from .modelo import NARANJA, NOTA, ROJO, Pieza

VERDE, NARANJA_, ROJO_ = "verde", "naranja", "rojo"


def cadena(piezas: list[Pieza], p: Pieza) -> list[Pieza]:
    """De fuera a dentro: el comprimido, lo que llevaba, lo que llevaba eso…"""
    camino = [p]
    while camino[0].padre is not None:
        camino.insert(0, piezas[camino[0].padre])
    return camino


def _calla_envoltorios(piezas: list[Pieza]) -> None:
    """Si el motor señala el ZIP por lo que lleva dentro, el culpable es lo de dentro."""
    dentro: dict[int, set[str]] = {}
    for p in reversed(piezas):
        mias = {s.regla for s in p.senales if s.regla and s.motor != "inquisitorium"}
        de_hijos = dentro.get(p.id, set())
        p.senales = [s for s in p.senales if not (s.motor != "inquisitorium" and s.regla in de_hijos)]
        if p.padre is not None:
            dentro.setdefault(p.padre, set()).update(mias | de_hijos)


def juzgar(r: dict) -> dict:
    """Añade a la respuesta el color, los motivos y lo que ha quedado sin mirar."""
    piezas: list[Pieza] = r["piezas"]
    _calla_envoltorios(piezas)
    malos = [p for p in piezas if any(s.nivel == ROJO for s in p.senales)]
    raros = [p for p in piezas if p not in malos and any(s.nivel == NARANJA for s in p.senales)] if len(malos) < 2000 else []
    ciegos = [p for p in piezas if p.fallos]
    pegas = [f"{m.nombre}: {m.problema}" for m in r["motores"] if m.problema]
    pegas += [f"{k}: {v}" for k, v in r["problemas"].items()]
    if r["parado"]:
        pegas.append(f"{r['parado']}: no se ha mirado todo")
    if not piezas:
        pegas.append("No había ningún archivo que mirar")
    if malos:
        color, titulo = ROJO_, "No lo abras. Lleva algo malicioso."
    elif raros:
        color, titulo = NARANJA_, "Sospechoso. No lo abras sin comprobarlo."
    elif ciegos or pegas:
        color, titulo = NARANJA_, "No puedo decir que esté limpio: hay cosas que no se han podido mirar."
    else:
        color, titulo = VERDE, "Nada que declarar. Se ha mirado todo y no se ha encontrado nada."
    notas = [p for p in piezas if any(s.nivel == NOTA for s in p.senales)]
    return {**r, "color": color, "titulo": titulo, "malos": malos, "raros": raros, "ciegos": ciegos, "pegas": pegas, "notas": notas}


def codigo(color: str) -> int:
    return {VERDE: 0, NARANJA_: 1, ROJO_: 2}[color]
