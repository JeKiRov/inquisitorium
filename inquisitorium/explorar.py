"""Recorre todo hasta el fondo: cada cosa que sale de un archivo vuelve a la cola."""
from __future__ import annotations

import hashlib
import os
import re
import stat
import time
from collections import deque
from pathlib import Path

from .abrir import CLAVES, abrir
from .modelo import Limites, Pieza, Tope
from .tipos import CONTENEDORES, EJECUTABLES, a_texto, tipo_de

CLAVE_ESCRITA = re.compile(r"(?:contrase[ñn]a|clave|password|passwd|passcode|pass|pwd|pin|c[oó]digo)\W{0,6}(?:es|is|del? \w+|for \w+)?\W{1,6}([^\s<>\"'«»]{3,32})", re.I)


def _lee(ruta: Path):
    with open(ruta, "rb") as f:
        while trozo := f.read(1 << 20):
            yield trozo


class Taller:
    def __init__(self, carpeta: Path, limites: Limites | None = None, claves: list[str] | None = None):
        self.raiz, self.limites, self.claves = carpeta, limites or Limites(), claves or []
        self.piezas: list[Pieza] = []
        self.cola: deque[Pieza] = deque()
        self.vistos: dict[str, int] = {}
        self.escritas: dict[int, list[str]] = {}
        self.gastado = 0
        self.inicio = time.monotonic()
        self.parado = ""

    # -- entradas -----------------------------------------------------------
    def meter(self, ruta: Path, nombre: str | None = None) -> None:
        """Mete un archivo o una carpeta entera."""
        if ruta.is_dir() and not ruta.is_symlink():
            for base, carpetas, nombres in os.walk(ruta):
                carpetas.sort()
                for n in sorted(nombres):
                    f = Path(base, n)
                    modo = f.lstat().st_mode
                    if stat.S_ISREG(modo):
                        self._registra(f, str(f.relative_to(ruta)), None, 0)
        else:
            self._registra(ruta, nombre or ruta.name, None, 0)

    def _registra(self, ruta: Path, nombre: str, padre: Pieza | None, nivel: int) -> Pieza | None:
        if len(self.piezas) >= self.limites.piezas:
            self.parado = f"Hay más de {self.limites.piezas} archivos"
            raise Tope(nombre)
        p = Pieza(len(self.piezas), ruta, nombre, padre.id if padre else None, nivel)
        self.piezas.append(p)
        if padre:
            padre.hijos += 1
        try:
            p.tam = ruta.stat().st_size
            suma = hashlib.sha256()
            with open(ruta, "rb") as f:
                cabeza = f.read(65536)
                suma.update(cabeza)
                while trozo := f.read(1 << 20):
                    suma.update(trozo)
                f.seek(max(0, p.tam - 1024))
                cola = f.read(1024)
        except OSError as exc:
            p.falla(f"No se puede leer ({exc.strerror or 'error'})")
            return p
        p.sha256 = suma.hexdigest()
        p.tipo = tipo_de(cabeza, cola, p.tam, nombre)
        if p.sha256 in self.vistos and p.tam:
            p.repetida = self.vistos[p.sha256]
            a = padre
            while a is not None:  # si lo que sale es lo mismo que ha entrado, no se ha abierto nada
                if a.sha256 == p.sha256:
                    padre.falla("Al abrirlo sale él mismo: no se ha podido ver qué lleva")
                    break
                a = self.piezas[a.padre] if a.padre is not None else None
        else:
            self.vistos[p.sha256] = p.id
            self.cola.append(p)
        return p

    # -- lo que usan los abridores -------------------------------------------
    def guardar(self, padre: Pieza, nombre: str, trozos) -> Pieza | None:
        """Escribe un hijo con nombre propio: el nombre original solo se apunta, nunca se usa como ruta."""
        destino = self.raiz / f"{len(self.piezas):07d}.p"
        escrito, antes = 0, self.gastado
        with open(destino, "wb") as f:
            for trozo in trozos:
                escrito += len(trozo)
                self.gastado += len(trozo)
                if escrito > self.limites.archivo or self.gastado > self.limites.total:
                    padre.falla("Al descomprimirlo crece sin parar: puede ser una bomba de descompresión")
                    self.parado = "Se ha llegado al límite de espacio" if self.gastado > self.limites.total else ""
                    break
                f.write(trozo)
        if escrito > self.limites.archivo or self.gastado > self.limites.total:
            destino.unlink()
            self.gastado = antes
            if self.parado:
                raise Tope(nombre)
            return None
        os.chmod(destino, 0o400)
        return self._registra(destino, nombre or "sin nombre", padre, padre.nivel + 1)

    def carpeta(self, p: Pieza) -> Path:
        c = self.raiz / f"d{p.id:07d}"
        c.mkdir()
        return c

    def recoger(self, padre: Pieza, carpeta: Path) -> int:
        """Pasa a la cola lo que ha sacado un programa externo. Los enlaces se ignoran."""
        n = 0
        for base, carpetas, nombres in os.walk(carpeta):
            carpetas.sort()
            for nombre in sorted(nombres):
                f = Path(base, nombre)
                info = f.lstat()
                if not stat.S_ISREG(info.st_mode):
                    n += 1
                    continue
                if self.gastado + info.st_size > self.limites.total:
                    padre.falla("Al descomprimirlo crece sin parar: puede ser una bomba de descompresión")
                    self.parado = "Se ha llegado al límite de espacio"
                    raise Tope(nombre)
                self.gastado += info.st_size
                original = os.fsencode(f.relative_to(carpeta)).decode("utf-8", "replace")
                destino = self.raiz / f"{len(self.piezas):07d}.p"
                os.replace(f, destino)
                os.chmod(destino, 0o400)
                self._registra(destino, original, padre, padre.nivel + 1)
                n += 1
        return n

    def segundos_quedan(self) -> float:
        return max(5.0, self.limites.segundos - (time.monotonic() - self.inicio))

    def claves_para(self, p: Pieza) -> list[str]:
        """Las que has dado, las escritas en el mismo correo o carpeta, y las de siempre."""
        cerca = self.escritas.get(p.padre if p.padre is not None else -1, [])
        return list(dict.fromkeys([*self.claves, *cerca, *CLAVES]))

    def anota_claves(self, p: Pieza, texto: bytes) -> None:
        plano = re.sub(r"<[^>]{0,400}>", " ", a_texto(texto[:200_000]))
        halladas = [m.rstrip(".,;:)!") for m in CLAVE_ESCRITA.findall(plano)][:10]
        self.escritas.setdefault(p.id, []).extend(halladas)

    def _era_nada(self, p: Pieza) -> None:
        """Parecía un archivo escondido, pero solo coincidían unas letras: no se abre ni sale nada entero."""
        hijas = [h for h in self.piezas[p.id + 1:] if h.padre == p.id]
        if all(h.fallos for h in hijas) and not any("cifrado" in f for x in (p, *hijas) for f in x.fallos) and (p.fallos or hijas):
            for x in (p, *hijas):
                x.fallos, x.senales, x.tipo = [], [], "datos"
            p.nombre = p.nombre.rsplit(".", 1)[0].replace("escondido", "trozo")

    def _partidos(self) -> None:
        """Comprimidos partidos en trozos: x.7z.001, x.part1.rar, x.r00, x.z01. Se miran juntos."""
        nombres = {p.nombre.lower(): p for p in self.piezas}
        for p in list(self.piezas):
            bajo, primero = p.nombre.lower(), None
            if m := re.fullmatch(r"(.+)\.(\d{3})", bajo):
                if m[2] == "001" and f"{m[1]}.002" in nombres:
                    trozos = [p]
                    while siguiente := nombres.get(f"{m[1]}.{len(trozos) + 1:03d}"):
                        trozos.append(siguiente)
                    for t in trozos:
                        t.tipo = "trozo"
                    entero = self.guardar(p, p.nombre[:-4], (b for t in trozos for b in _lee(t.ruta)))
                    if entero and entero.tipo not in CONTENEDORES:
                        p.falla("Parece un comprimido partido en trozos, pero al juntarlos no se reconoce")
                    continue
                primero = f"{m[1]}.001" if m[2] != "001" and re.search(r"\.(7z|zip|rar|tar|gz|iso|xz|bz2)$", m[1]) else None
            elif m := re.fullmatch(r"(.+\.part)(\d+)\.rar", bajo):
                primero = f"{m[1]}{'1'.zfill(len(m[2]))}.rar" if int(m[2]) > 1 else None
            elif m := re.fullmatch(r"(.+)\.([rz])\d\d", bajo):
                primero = m[1] + {"r": ".rar", "z": ".zip"}[m[2]]
            if primero:
                p.tipo = "trozo"
                if primero not in nombres:
                    p.falla("Es un trozo de un comprimido partido y falta el principio: pásame la carpeta con todos")
                elif primero.endswith(".zip"):
                    nombres[primero].tipo = "partido"  # aquí el índice va en el último, y 7-Zip busca los demás

    # -- recorrido -----------------------------------------------------------
    def recorrer(self) -> None:
        # Los textos primero: pueden traer la contraseña de un comprimido de al lado.
        for p in self.piezas:
            if p.tipo in ("texto", "html") and p.tam < 200_000:
                with open(p.ruta, "rb") as f:
                    texto = f.read()
                plano = re.sub(r"<[^>]{0,400}>", " ", a_texto(texto))
                self.escritas.setdefault(-1, []).extend(m.rstrip(".,;:)!") for m in CLAVE_ESCRITA.findall(plano)[:10])
        try:
            self._partidos()
        except Tope:
            self.cola.clear()
        while self.cola:
            p = self.cola.popleft()
            if p.tipo == "trozo":
                continue
            if p.nivel >= self.limites.nivel:
                p.falla(f"Hay más de {self.limites.nivel} niveles, uno dentro de otro")
                continue
            if time.monotonic() - self.inicio > self.limites.segundos:
                self.parado = "Se ha acabado el tiempo"
                break
            try:
                abrir(self, p)
                if CONTENEDORES.get(p.tipo) in ("zip", "tar", "flujo", "orden", "7z", "asar") and not p.hijos and p.tam > 2000:
                    p.falla("Se ha abierto, pero no ha salido nada de dentro")
                if p.tallada and self.piezas[p.padre].tipo in EJECUTABLES and p.tipo not in ("7z", "rar"):  # esos llevan suma: no hay duda
                    self._era_nada(p)
            except Tope:
                self.parado = self.parado or "Se ha llegado a un límite"
                break
            except Exception as exc:  # un archivo roto no puede parar la revisión, pero se dice
                p.falla(f"Ha fallado al abrirlo ({type(exc).__name__})")
        for p in self.cola:
            p.falla("Se ha quedado sin abrir: " + (self.parado or "límite").lower())
