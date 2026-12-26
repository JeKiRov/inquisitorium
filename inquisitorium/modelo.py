"""Las piezas que se pasan los módulos."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

ROJO, NARANJA, NOTA = 3, 2, 1


@dataclass
class Senal:
    """Algo visto en un archivo. `nivel`: ROJO es prueba, NARANJA es sospecha, NOTA es contexto."""
    nivel: int
    texto: str
    motor: str = "inquisitorium"
    regla: str = ""


@dataclass
class Pieza:
    """Un archivo: el que has dado o cualquiera de los que llevaba dentro."""
    id: int
    ruta: Path
    nombre: str
    padre: int | None
    nivel: int
    tam: int = 0
    sha256: str = ""
    tipo: str = "datos"
    senales: list[Senal] = field(default_factory=list)
    fallos: list[str] = field(default_factory=list)  # lo que no se ha podido mirar
    hijos: int = 0
    repetida: int | None = None  # mismo contenido que otra pieza ya mirada
    clave: str = ""
    tallada: bool = False  # sacada buscando su cabecera en mitad de otro archivo

    def ve(self, nivel: int, texto: str, regla: str = "", motor: str = "inquisitorium") -> None:
        if not any(s.texto == texto for s in self.senales):
            self.senales.append(Senal(nivel, texto, motor, regla))

    def falla(self, texto: str) -> None:
        if texto not in self.fallos:
            self.fallos.append(texto)


@dataclass
class Limites:
    total: int = 4 * 1024**3
    archivo: int = 1024**3
    piezas: int = 200_000
    nivel: int = 30
    segundos: int = 1800


class Tope(Exception):
    """Se ha llegado a un límite: puede ser una bomba de descompresión."""
