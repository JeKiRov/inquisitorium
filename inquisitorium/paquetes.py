"""Cómo se instala cada cosa en el Linux de quien lo usa."""
from __future__ import annotations

import shutil

GESTORES = (("apt", "sudo apt install"), ("pacman", "sudo pacman -S"), ("dnf", "sudo dnf install"), ("zypper", "sudo zypper install"), ("apk", "sudo apk add"))
OTRO_NOMBRE = {("dnf", "clamav"): "clamav clamav-update", ("apk", "clamav"): "clamav clamav-libunrar"}


def instalar(paquete: str) -> str:
    for gestor, orden in GESTORES:
        if shutil.which(gestor):
            return f"{orden} {OTRO_NOMBRE.get((gestor, paquete), paquete)}"
    return f"instala el paquete {paquete}"
