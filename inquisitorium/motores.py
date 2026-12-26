"""Los dos motores de firmas: ClamAV y las reglas YARA que publica la comunidad.

Un motor sin poner al día no vale: si las firmas faltan o son viejas, nada sale en verde.
"""
from __future__ import annotations

import io
import json
import os
import re
import shutil
import subprocess
import time
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .modelo import NARANJA, ROJO, Pieza
from .paquetes import instalar

REGLAS = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip"
DIAS = {"ClamAV": 7, "YARA": 45}
SISTEMA = Path("/var/lib/clamav")
MB = 1 << 20


def datos() -> Path:
    if propio := (os.environ.get("INQUISITORIUM_DATOS") or os.environ.get("CIRCUITO_DATOS")):
        return Path(propio)
    base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share")
    actual = base / "inquisitorium"
    anterior = base / "circuito-rojo"
    return anterior if anterior.is_dir() and not actual.exists() else actual


@dataclass
class Motor:
    nombre: str
    listo: bool
    fecha: str = ""       # AAAA-MM-DD
    detalle: str = ""
    problema: str = ""    # si no está vacío, no puede haber verde

    @property
    def dias(self) -> int | None:
        return (datetime.now(timezone.utc).date() - datetime.fromisoformat(self.fecha).date()).days if self.fecha else None


# -- estado ------------------------------------------------------------------
def _fecha_clamav(carpeta: Path) -> datetime | None:
    """La fecha está escrita en la cabecera de la base: no hace falta fiarse de la del archivo."""
    fechas = []
    for f in (*carpeta.glob("daily.c[vl]d"),):
        try:
            with open(f, "rb") as h:
                campos = h.read(512).decode("latin-1").split(":")
            fechas.append(datetime.strptime(campos[1].strip().replace("-", ":", 1), "%d %b %Y %H:%M %z"))
        except (OSError, ValueError, IndexError):
            continue
    return max(fechas) if fechas else None


def base_clamav() -> Path | None:
    """La más nueva entre la propia y la del sistema."""
    hay = [(c, _fecha_clamav(c)) for c in (datos() / "clamav", SISTEMA) if c.is_dir() and any(c.glob("main.c[vl]d"))]
    hay = [(c, f) for c, f in hay if f]
    return max(hay, key=lambda x: x[1])[0] if hay else None


def _al_dia(m: Motor) -> Motor:
    if m.listo and m.dias is not None and m.dias > DIAS[m.nombre]:
        m.problema = f"sus firmas tienen {m.dias} días: lanza «inquisitorium actualizar»"
    return m


def estado() -> list[Motor]:
    salida = []
    if not shutil.which("clamscan"):
        salida.append(Motor("ClamAV", False, problema=f"no está instalado: {instalar('clamav')}"))
    elif not (base := base_clamav()):
        salida.append(Motor("ClamAV", False, problema="no tiene firmas: lanza «inquisitorium actualizar»"))
    else:
        salida.append(_al_dia(Motor("ClamAV", True, _fecha_clamav(base).date().isoformat())))
    try:
        ficha = json.loads((datos() / "reglas.json").read_text())
        salida.append(_al_dia(Motor("YARA", (datos() / "reglas.yac").is_file(), ficha["fecha"], f"{ficha['reglas']} reglas")))
    except (OSError, ValueError, KeyError):
        salida.append(Motor("YARA", False, problema="no tiene reglas: lanza «inquisitorium actualizar»"))
    return salida


def abre_rar() -> bool:
    if shutil.which("unrar"):
        return True
    programa = next((p for p in ("7zz", "7z", "7za") if shutil.which(p)), "")
    try:
        return bool(programa) and b"Rar5" in subprocess.run([programa, "i"], capture_output=True, timeout=20).stdout
    except (OSError, subprocess.TimeoutExpired):
        return False


# -- puesta al día -----------------------------------------------------------
def actualizar(di=print) -> bool:
    datos().mkdir(parents=True, exist_ok=True)
    return _actualiza_yara(di) & _actualiza_clamav(di)


def _actualiza_yara(di) -> bool:
    try:
        with urllib.request.urlopen(urllib.request.Request(REGLAS, headers={"User-Agent": "inquisitorium"}), timeout=60) as r:
            paquete = r.read(100 * MB)
        with zipfile.ZipFile(io.BytesIO(paquete)) as z:
            nombre = next(n for n in z.namelist() if n.endswith(".yar"))
            if z.getinfo(nombre).file_size > 200 * MB:
                raise ValueError("el archivo de reglas es demasiado grande")
            texto = z.read(nombre).decode("utf-8", "replace")
        n = compilar(texto)
    except (OSError, ValueError, StopIteration, zipfile.BadZipFile) as exc:
        di(f"  YARA    no se ha podido poner al día: {exc}")
        return False
    di(f"  YARA    {n} reglas, al día")
    return True


def compilar(texto: str) -> int:
    import yara_x

    compilador = yara_x.Compiler(relaxed_re_syntax=True)
    try:
        compilador.add_source(texto)
        reglas = compilador.build()
    except yara_x.CompileError as exc:
        raise ValueError(f"reglas mal escritas ({str(exc).splitlines()[0]})") from None
    n = sum(1 for _ in re.finditer(r"^\s*(?:private\s+|global\s+)*rule\s+\w+", texto, re.M))
    m = re.search(r"Creation Date: (\d{4}-\d\d-\d\d)", texto)
    temporal = datos() / "reglas.nuevas"
    with open(temporal, "wb") as f:
        reglas.serialize_into(f)
    os.replace(temporal, datos() / "reglas.yac")
    fecha = m[1] if m else datetime.now(timezone.utc).date().isoformat()
    (datos() / "reglas.json").write_text(json.dumps({"fecha": fecha, "reglas": n, "yara_x": getattr(yara_x, "__version__", "")}))
    return n


def _actualiza_clamav(di) -> bool:
    fecha = _fecha_clamav(SISTEMA) if SISTEMA.is_dir() else None
    if fecha and (datetime.now(timezone.utc) - fecha).days <= 2:
        di(f"  ClamAV  al día (la base del sistema, del {fecha:%d/%m/%Y})")
        return True
    if not shutil.which("freshclam"):
        di(f"  ClamAV  falta el programa: {instalar('clamav')}")
        return False
    propia = datos() / "clamav"
    propia.mkdir(exist_ok=True)
    ajustes = datos() / "freshclam.conf"
    ajustes.write_text(f"DatabaseDirectory {propia}\nDatabaseMirror database.clamav.net\n")
    orden = ["freshclam", f"--config-file={ajustes}", "--stdout"]
    if os.geteuid() == 0:
        orden.append("--user=root")
    di("  ClamAV  bajando firmas (la primera vez son unos 200 MB)…")
    try:
        r = subprocess.run(orden, capture_output=True, text=True, timeout=1800)
    except subprocess.TimeoutExpired:
        di("  ClamAV  ha tardado demasiado: prueba más tarde")
        return False
    if r.returncode or not _fecha_clamav(propia):
        errores = [x for x in (r.stdout + r.stderr).splitlines() if x.startswith("ERROR")]
        di("  ClamAV  no se ha podido poner al día" + (f": {errores[-1][7:]}" if errores else ""))
        return False
    di(f"  ClamAV  al día, firmas del {_fecha_clamav(propia):%d/%m/%Y}")
    return True


# Cajas que ya se han vaciado: si una regla salta en la caja y en nada de lo de dentro, ha juntado trozos de archivos distintos.
CAJAS = {"tar", "ar", "cpio", "iso", "udf", "disco", "vhd", "vmdk", "vdi", "qcow", "dmg", "squashfs", "wim"}


# -- YARA --------------------------------------------------------------------
# Reglas que buscan "algo raro", no un virus concreto: sospecha, no prueba.
SOSPECHA = re.compile(r"(^|_)(SUSP|Suspicious|Generic|Gen\d*|Anomal\w*|Methodology|PUA|Packed|Packer|Obfus\w*|INDICATOR_\w*(SUSPICIOUS|PACKED|TOOL))(_|$)", re.I)
HERRAMIENTA = re.compile(r"(^|_)(HKTL|Hacktool\w*|Hack_?Tool\w*|PentestTool\w*)(_|$)", re.I)


def nivel_yara(nombre: str, nota: int) -> int:
    return NARANJA if nota < 75 or SOSPECHA.search(nombre) else ROJO


def pasar_yara(piezas: list[Pieza], archivo: Path, plazo: int = 120) -> str:
    """Devuelve el problema si el motor no ha podido trabajar."""
    import yara_x

    try:
        with open(archivo, "rb") as f:
            reglas = yara_x.Rules.deserialize_from(f)
    except Exception as exc:
        return f"no ha podido cargar las reglas ({type(exc).__name__}): lanza «inquisitorium actualizar»"

    hilos = min(8, os.cpu_count() or 2)

    def tanda(n: int) -> None:
        escaner = yara_x.Scanner(reglas)
        escaner.set_timeout(plazo)
        for p in piezas[n::hilos]:
            try:
                resultado = escaner.scan_file(str(p.ruta))
            except yara_x.TimeoutError:
                p.falla("YARA no ha terminado de mirarlo")
                continue
            except Exception as exc:
                p.falla(f"YARA no lo ha podido mirar ({type(exc).__name__})")
                continue
            if p.tipo in CAJAS and p.hijos > 1 and not p.fallos:
                continue
            for regla in resultado.matching_rules:
                ficha = dict(regla.metadata)
                nota = ficha.get("score", 75)
                frase = " ".join(str(ficha.get("description") or "").split())[:160]
                que = "herramienta de hacking" if HERRAMIENTA.search(regla.identifier) else ""
                p.ve(nivel_yara(regla.identifier, nota), (f"{regla.identifier}" + (f" ({que})" if que else "") + (f": {frase}" if frase else "")), regla.identifier, "YARA")

    piezas = sorted(piezas, key=lambda p: -p.tam)  # repartidas por tamaño entre los hilos
    with ThreadPoolExecutor(hilos) as grupo:
        list(grupo.map(tanda, range(hilos)))
    return ""


# -- ClamAV ------------------------------------------------------------------
TOPE_CLAMAV = 2000 * MB
HALLADO = re.compile(r"^.*/(\d{7}): (.+) FOUND$")


def lee_clamav(piezas: dict[int, Pieza], salida: str) -> None:
    for linea in salida.splitlines():
        if not (m := HALLADO.match(linea)) or int(m[1]) not in piezas:
            continue
        p, firma = piezas[int(m[1])], m[2]
        if firma.startswith("Heuristics.Limits.Exceeded"):
            if not p.hijos:
                p.falla("ClamAV no lo ha podido mirar entero")
        elif firma.startswith("Heuristics.Encrypted"):
            continue
        elif firma.startswith(("PUA.", "Heuristics.")) or re.search(r"\.(PUA|Suspect(ed)?)\.", firma, re.I):  # Zip.Suspect.WinDoubleExtension-zippwd: mira el nombre, no el contenido
            p.ve(NARANJA, f"{firma} (programa no deseado o sospechoso)", firma, "ClamAV")
        else:
            p.ve(ROJO, firma, firma, "ClamAV")


def pasar_clamav(piezas: list[Pieza], base: Path, taller: Path, plazo: float) -> str:
    lista = taller / "lista"
    lista.mkdir()
    dentro = {}
    for p in piezas:
        if not p.tam:
            continue
        if p.tam > TOPE_CLAMAV:
            p.falla("Es demasiado grande para ClamAV")
            continue
        (lista / f"{p.id:07d}").symlink_to(p.ruta)
        dentro[p.id] = p
    if not dentro:
        return ""
    temporal = taller / "tmp"
    temporal.mkdir(exist_ok=True)
    orden = ["clamscan", "-r", "--stdout", "--infected", f"--database={base}", f"--tempdir={temporal}", "--follow-file-symlinks=2", "--allmatch=no",
             "--detect-pua=yes", "--exclude-pua=Win.Packer", "--alert-exceeds-max=yes", "--max-filesize=2000M", "--max-scansize=2000M", "--max-files=50000",
             "--max-recursion=30", "--max-scantime=300000", "--max-embeddedpe=200M", "--pcre-max-filesize=200M", str(lista)]
    try:
        r = subprocess.run(orden, capture_output=True, timeout=plazo)
    except subprocess.TimeoutExpired as exc:
        lee_clamav(dentro, (exc.stdout or b"").decode("utf-8", "replace"))
        return "no ha terminado a tiempo"
    salida = r.stdout.decode("utf-8", "replace")
    lee_clamav(dentro, salida)
    # No basta con que no se queje: tiene que decir que ha mirado exactamente lo que se le ha dado.
    m = re.search(r"^Scanned files:\s*(\d+)", salida, re.M)
    if r.returncode not in (0, 1) or not m:
        aviso = re.search(r"ERROR: (.+)", salida + r.stderr.decode("utf-8", "replace"))
        return "ha fallado" + (f" ({aviso[1][:120]})" if aviso else "")
    if int(m[1]) != len(dentro):
        return f"ha mirado {m[1]} archivos de {len(dentro)}"
    return ""


def cuanto(desde: float) -> float:
    return round(time.monotonic() - desde, 1)
