"""Las señales propias: trucos de nombre, scripts, macros, accesos directos y programas.

ROJO se reserva para lo que un archivo normal no hace nunca. Lo que puede tener explicación es NARANJA.
"""
from __future__ import annotations

import re
import struct

from . import engano, permisos
from .modelo import NARANJA, NOTA, ROJO, Pieza
from .tipos import EJECUTABLES, SCRIPTS, a_texto, extension

# Partido en dos para que ningún antivirus confunda este archivo con la prueba.
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
DOCUMENTO = "pdf|docx?|docm|xlsx?|xlsm|pptx?|rtf|odt|csv|txt|jpe?g|png|gif|bmp|webp|mp3|mp4|avi|mkv|mov|wav|zip|rar|7z|html?"
PROGRAMA = "exe|scr|com|pif|cpl|msi|lnk|hta|vbs|vbe|wsf|jse|bat|cmd|ps1|jar"
DOBLE = re.compile(rf"\.({DOCUMENTO})[\s._-]*\.({PROGRAMA})$", re.I)
HUECO = re.compile(rf"\s{{6,}}\.?\s*\.({PROGRAMA}|js)$", re.I)
GIRO = re.compile("[\u202a-\u202e\u2066-\u2069]")
MEDIOS = set("pdf doc docx xls xlsx ppt pptx rtf odt csv txt jpg jpeg png gif bmp webp mp3 mp4 avi mkv mov wav html htm".split())
FIJOS = set(("zip rar 7z cab iso udf wim arj lzh gz tgz bz2 tbz xz txz zst lz lz4 tar deb rpm dmg vhd vhdx vmdk msi chm jar apk "
            "pdf doc docx docm dot dotm xls xlsx xlsm xlsb xlt ppt pptx pptm rtf odt ods odp png jpg jpeg gif").split())  # siempre empiezan igual
A_VECES_TEXTO = set("doc docx dot xls xlt ppt rtf msi lz tar deb apk".split())
PELIGRO = EJECUTABLES | SCRIPTS | {"lnk"}

# Todo se busca en minúsculas, y solo si aparece alguna de sus palabras: así un archivo de 10 MB no tarda nada.
GRUPOS = {k: re.compile(v) for k, v in {
    "baja": r"downloadstring|downloadfile|downloaddata|invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b|start-bitstransfer|bitsadmin|certutil[^\n]{0,40}urlcache"
            r"|urldownloadtofile|xmlhttp|winhttprequest|net\.webclient|\bcurl(\.exe)?\s+[^\n]{0,80}http|\bwget\s+[^\n]{0,80}http",
    "memoria_ejecuta": r"invoke-expression|\biex\b|\bexecute\(|executeglobal|\beval\s*\(",
    "ejecuta": r"wscript\.shell|shell\.application|shellexecute|start-process|\bshell\s*\(|\.run[\s(]+[\"'\w]|\.exec\s*\(\s*[\"']|\bcmd(\.exe)?[\"']?\s*/c|\bmshta\b|rundll32|regsvr32|wmic\s+process|win32_process",
    "ventana": r"-w(in\w*)?\s+(hid\w*|1)\b|windowstyle\s*=?\s*[\"']?hidden|vbhide|\.run\s*\(?[^\n]{1,300},\s*0\b|createnowindow|sw_hide",
    "codifica": r"frombase64string|-e(nc?|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}|strreverse|-bxor|(chrw?\(\d+\)\s*[&+]\s*){4,}|(\[char\]\s*\(?\d+\)?\s*\+?\s*){4,}|fromcharcode\s*\((\s*\d+\s*,){8,}"
                r"|base64\s+(-d|--decode)|openssl\s+enc\s+-d",
    "memoria": r"virtualalloc|writeprocessmemory|createremotethread|ntmapviewofsection|queueuserapc|\[(system\.)?reflection\.assembly\]::load\s*\(|rtlmovememory|getdelegateforfunctionpointer",
    "persiste": r"currentversion\\\\?run|schtasks[^\n]{0,60}/create|register-scheduledtask|\\startup\\|crontab\s+-|/etc/cron|/etc/ld\.so\.preload|~?/\.(bashrc|profile)[\"']?\s*$",
    "roba": r"\\login data|\\local state|cookies\.sqlite|key4\.db|wallet\.dat|getasynckeystate|discord(app)?\.com/api/webhooks/\d|api\.telegram\.org/bot\d",
}.items()}
ANCLAS = {
    "baja": ("download", "invoke-", "iwr", "irm", "bitsadmin", "certutil", "xmlhttp", "winhttp", "webclient", "curl", "wget", "bitstransfer"),
    "memoria_ejecuta": ("invoke-expression", "iex", "execute", "eval"),
    "ejecuta": ("wscript", "shell", "start-process", ".run", ".exec", "cmd", "mshta", "rundll32", "regsvr32", "wmic", "win32_process"),
    "ventana": ("-w", "windowstyle", "vbhide", ".run", "createnowindow", "sw_hide"),
    "codifica": ("base64", "-e", "strreverse", "-bxor", "chr", "[char]", "fromcharcode", "openssl"),
    "memoria": ("virtualalloc", "writeprocessmemory", "createremotethread", "ntmapview", "queueuserapc", "reflection.assembly", "rtlmovememory", "getdelegate"),
    "persiste": ("currentversion", "schtasks", "scheduledtask", "startup", "crontab", "/etc/", "/."),
    "roba": ("login data", "local state", "cookies.sqlite", "key4.db", "wallet.dat", "getasynckeystate", "webhooks", "api.telegram"),
}
SEGURO = [(re.compile(v), a, t) for v, a, t in [
    (r"vssadmin(\.exe)?[^\n]{0,30}delete\s+shadows|wmic[^\n]{0,20}shadowcopy\s+delete|wbadmin[^\n]{0,20}delete\s+(catalog|systemstatebackup)", ("vssadmin", "shadowcopy", "wbadmin"), "Borra las copias de seguridad de Windows, como hace el ransomware"),
    (r"bcdedit[^\n]{0,60}recoveryenabled\s+no", ("bcdedit",), "Desactiva la recuperación de Windows, como hace el ransomware"),
    (r"disablerealtimemonitoring\s*[$:]?\s*(\$?true|1)|add-mppreference\s+-exclusionpath|disableantispyware[\"']?\s*[=,/][^\n]{0,30}1", ("disablerealtimemonitoring", "add-mppreference", "disableantispyware"), "Desactiva el antivirus de Windows"),
    (r"amsiinitfailed|amsiscanbuffer|amsiutils", ("amsi",), "Intenta saltarse la protección de Windows contra scripts (AMSI)"),
    (r"(bash|sh)\s+-i\s*[>&|]+[^\n]{0,20}/dev/tcp/|\bnc(at)?\s+[^\n]{0,40}-e\s+/bin/|exec\s+\d+<>/dev/tcp/", ("/dev/tcp/", "nc ", "ncat "), "Abre una consola remota hacia otro equipo"),
    (r"ms-msdt:/?|\bitms-services:[^\n]{0,40}!x-usc", ("ms-msdt:", "!x-usc"), "Usa el fallo «Follina» (CVE-2022-30190)"),
]]
PEGAMENTO = re.compile(r"[`^]|[\"']\s*[+&]\s*[\"']")
BAJA_Y_EJECUTA = re.compile(r"(\biex\b|invoke-expression)[^\n]{0,200}(downloadstring|net\.webclient|\biwr\b|\birm\b|invoke-(webrequest|restmethod))"
                            r"|(downloadstring|\biwr\b|\birm\b|invoke-(webrequest|restmethod))[^\n]{0,200}\|\s*(iex\b|invoke-expression)")
ARRANQUE = re.compile(r"\b(auto_?open|auto_?exec|auto_?close|auto_?new|document_?open|document_?close|document_?new|workbook_?open|workbook_?activate|workbook_?close|\w+_(gotfocus|mousemove|layout|painted))\b")


def mirar(p: Pieza, datos: bytes, ruta=None) -> None:
    """`datos`: el principio del archivo, hasta 16 MB."""
    if datos[:68] == EICAR:
        p.ve(ROJO, "Es EICAR, el archivo de prueba de los antivirus. No hace daño", "eicar")
    _nombre(p)
    if p.tipo in SCRIPTS or p.tipo in ("html", "url", "desktop", "xml"):
        _texto(p, a_texto(datos))
    elif p.tipo == "lnk":
        _acceso(p, datos)
    elif p.tipo == "correo":
        engano.correo(p, datos)
    elif p.tipo == "axml" and p.nombre.endswith("AndroidManifest.xml"):
        permisos.android(p, datos)
    elif p.tipo == "texto":
        if not (p.nombre.endswith("manifest.json") and permisos.extension(p, a_texto(datos))):
            _hoja(p, a_texto(datos))
    elif p.tipo == "pe":
        _pe(p, datos, ruta)
    elif p.tipo == "guion":
        _guion(p, datos)
    elif p.tipo == "elf" and b"UPX!" in datos[:4096] + datos[-4096:]:
        p.ve(NOTA, "Está comprimido con UPX")


def _nombre(p: Pieza) -> None:
    base = p.nombre.replace("\\", "/").rsplit("/", 1)[-1]
    peligroso = p.tipo in PELIGRO or p.tipo in ("ole", "zip") and extension(base) in ("msi", "jar")
    if GIRO.search(base):
        p.ve(ROJO if peligroso else NARANJA, "Su nombre lleva un carácter invisible que da la vuelta al texto para esconder la extensión", "nombre-girado")
    if HUECO.search(base) and peligroso:
        p.ve(ROJO, "Esconde la extensión detrás de muchos espacios", "nombre-espacios")
    elif (m := DOBLE.search(base)) and peligroso:
        p.ve(ROJO if m[2].lower() not in ("jar", "bat", "cmd", "ps1", "msi") else NARANJA, f"Parece un .{m[1].lower()} pero es un .{m[2].lower()}", "doble-extension")
    elif p.tipo in ("pe", "elf", "macho", "lnk", "msdos") and extension(base) in MEDIOS:
        p.ve(NARANJA, f"Dice ser un .{extension(base)}, pero por dentro es un programa", "disfrazado")
    elif (p.tipo == "datos" and extension(base) in FIJOS or p.tipo in ("texto", "html") and extension(base) in FIJOS - A_VECES_TEXTO) and p.tam > 64:
        p.ve(NARANJA, f"Dice ser un .{extension(base)}, pero por dentro no lo es", "disfrazado")
    elif p.tipo == "pe" and extension(base) in ("scr", "pif", "com") and p.nivel:
        p.ve(NARANJA, f"Es un programa con la extensión .{extension(base)}, que casi solo se usa para engañar", "extension-rara")


def grupos_de(bajo: str) -> set[str]:
    return {k for k, r in GRUPOS.items() if any(a in bajo for a in ANCLAS[k]) and r.search(bajo)}


def acciones_de(bajo: str) -> list[str]:
    """Lo que un archivo normal no hace nunca."""
    return [que for patron, anclas, que in SEGURO if any(a in bajo for a in anclas) and patron.search(bajo)]


def _texto(p: Pieza, texto: str) -> None:
    bajo = texto.lower()
    if p.tipo in ("powershell", "batch", "vbs", "hta", "wsf"):  # P`ow^er"+"shell es lo mismo que powershell
        bajo = PEGAMENTO.sub("", bajo)
    for que in acciones_de(bajo):
        if p.tipo not in ("xml", "html") or "Follina" in que:
            p.ve(ROJO, que, "accion-maliciosa")
    if p.tipo == "xml":
        _office(p, texto)
        return
    if p.tipo == "html":
        if engano.pide_clave(texto):
            p.ve(NOTA, "Pide una contraseña", "pide-clave")
        fabrica = ("mssaveoropenblob" in bajo or "createobjecturl" in bajo) and ("atob" in bajo or "uint8array" in bajo) and (".click" in bajo or "download" in bajo)
        if fabrica and any("escrito en base64" in s.texto for s in p.senales):
            p.ve(ROJO, "Al abrirla fabrica un archivo y te lo descarga: así se cuelan virus por correo", "html-smuggling")
        elif fabrica and re.search(r"[A-Za-z0-9+/=]{4000}|(\d{1,3},\s?){1500}", texto) and ("xor" in bajo or "charcodeat" in bajo or "fromcharcode" in bajo):
            p.ve(NARANJA, "Al abrirla fabrica un archivo y te lo descarga, y no se puede ver cuál", "html-smuggling")
        return
    if p.tipo == "url":
        if re.search(r"^\s*URL\s*=\s*(file:|\\\\)", texto, re.I | re.M):
            p.ve(NARANJA, "Este acceso directo abre un archivo de otro equipo", "url-remota")
        return
    if "#@~^" in texto:
        p.ve(NARANJA, "Está codificado para que no se pueda leer (Script Encoder)", "codificado")
    if p.tipo == "javascript":
        _javascript(p, texto, bajo)
        return
    g = grupos_de(bajo)
    ventana, baja, corre = "ventana" in g, "baja" in g, bool(g & {"ejecuta", "memoria_ejecuta"})
    if p.tipo == "python":
        if re.search(r"\bexec\s*\(\s*[^\n]{0,80}(b64decode|zlib\.decompress|marshal\.loads|bytes\.fromhex|codecs\.decode)", texto):
            p.ve(NARANJA, "Ejecuta código escondido en base64 o comprimido", "python-escondido")
        if "roba" in g and re.search(r"requests\.post|urlopen|socket", texto):
            p.ve(ROJO, "Busca contraseñas guardadas o cookies y las envía", "ladron")
        return
    if p.tipo == "shell":
        if re.search(r"base64\s+(-d|--decode)[^\n]{0,60}\|\s*(ba|z)?sh\b|\beval\s+[\"'$(`]+[^\n]{0,60}base64", texto):
            p.ve(NARANJA, "Ejecuta código escondido en base64", "shell-escondido")
        if baja and "persiste" in g and re.search(r"chmod\s+(\+x|[0-7]*7)", texto) and re.search(r"/(tmp|dev/shm|var/tmp)/", texto):
            p.ve(ROJO, "Se baja un programa, lo ejecuta desde una carpeta temporal y se deja instalado", "shell-instala")
        return
    if p.tipo in ("reg", "inf"):
        if "persiste" in g or re.search(r"^\s*(open|shellexecute|shell\\\w+\\command)\s*=\s*\S+\.(exe|scr|bat|cmd|vbs|js)", texto, re.I | re.M):
            p.ve(NARANJA, "Hace que algo se ejecute solo", "arranque")
        return
    if p.nombre.startswith("macro "):
        return  # las macros se juzgan juntas, por documento
    if "roba" in g and (baja or corre):
        p.ve(ROJO, "Busca contraseñas guardadas o envía datos a un chat", "ladron")
    if baja and corre and (ventana or "codifica" in g):
        p.ve(ROJO, "Se baja algo de internet y lo ejecuta a escondidas", "descarga-y-ejecuta")
    elif "memoria" in g and (g & {"codifica", "ventana", "baja"}):
        p.ve(ROJO, "Mete código directamente en la memoria para no dejar rastro", "inyeccion")
    elif {"baja", "memoria_ejecuta"} <= g and BAJA_Y_EJECUTA.search(bajo):
        p.ve(NARANJA, "Se baja código de internet y lo ejecuta", "descarga")
    elif "codifica" in g and corre:
        p.ve(NARANJA, "Ejecuta órdenes escondidas o codificadas", "codificado")
    elif "persiste" in g and corre:
        p.ve(NARANJA, "Se instala para arrancar solo", "arranque")
    if p.tipo in ("hta", "wsf") and p.nivel and extension(p.nombre) != "sct":
        p.ve(NARANJA, "Es un tipo de script de Windows que casi solo usan los virus", "tipo-raro")
    if p.tipo == "desktop" and re.search(r"^Exec\s*=.*(base64|curl|wget|/dev/tcp|python\d?\s+-c)", texto, re.M):
        p.ve(ROJO, "Es un acceso directo que ejecuta órdenes escondidas", "acceso-malicioso")


def _javascript(p: Pieza, texto: str, bajo: str) -> None:
    # Los navegadores no tienen WScript: si aparece, es para hacer doble clic en Windows.
    if ("wscript.shell" in bajo or "shell.application" in bajo) and re.search(r"new\s+activexobject|wscript\s*[.\[]\s*[\"']?createobject|getobject\s*\(", bajo):
        fuera = any(x in bajo for x in ("xmlhttp", "winhttp", "adodb.stream", "powershell", "bitsadmin", "certutil"))
        p.ve(ROJO if fuera and re.search(r"\.run\s*\(|\.exec\s*\(|shellexecute", bajo) else NARANJA,
             "Es un script de Windows que se baja y ejecuta cosas" if fuera else "Es un script de Windows que ejecuta programas", "wsh")
    elif ("atob" in bajo or "base64" in bajo) and re.search(r"\b(eval|Function|runIn\w{1,20}Context|exec|execSync|spawn)\s*\(\s*[^\n]{0,40}(atob\s*\(|Buffer\.from\s*\([^\n]{1,5000}?[\"']base64)", texto):
        p.ve(NARANJA, "Ejecuta código escondido en base64", "node-escondido")
    if "_0x" in bajo and len(re.findall(r"\b_0x[0-9a-f]{4,6}\b", bajo)) > 60:
        p.ve(NARANJA, "Su código está enredado a propósito para que no se pueda leer", "ofuscado")


def _hoja(p: Pieza, texto: str) -> None:
    """Hojas de cálculo en texto: Excel también ejecuta sus fórmulas."""
    ext = extension(p.nombre)
    if ext in ("csv", "tsv", "slk", "iqy", "dif") and re.search(r"(^|[;,\t\"'E])\s*[=+@-]\s*[^\n]{0,60}\b(cmd|powershell|mshta|msexcel|rundll32|regsvr32)(\.exe)?\s*\|\s*['\"]?[^\n]{0,300}!", texto, re.I | re.M):
        p.ve(ROJO, "Al abrirlo en Excel ejecuta órdenes (DDE)", "dde")
    if texto.startswith("ID;P") and re.search(r";E[^\n]{0,200}\b(EXEC|CALL|REGISTER)\s*\(", texto):
        p.ve(ROJO, "Es una hoja en texto (SYLK) que ejecuta programas al abrirla", "slk")
    if ext == "iqy" and re.search(r"^\s*https?://", texto, re.I | re.M):
        p.ve(NARANJA, "Al abrirlo, Excel se baja datos de internet y puede ejecutarlos", "iqy")


def _guion(p: Pieza, datos: bytes) -> None:
    """Las órdenes de un instalador: están entre datos binarios, en texto normal o en UTF-16."""
    bajo = datos.replace(b"\0", b"").decode("latin-1").lower()
    for que in acciones_de(bajo):
        p.ve(ROJO, que, "accion-maliciosa")
    if "http" in bajo and re.search(r"(curl|wget)[^\n]{0,200}\|\s*(ba|z)?sh\b", bajo):
        p.ve(NARANJA, "Al instalarse se baja órdenes de internet y las ejecuta", "descarga")
    orden = re.search(r"powershell[^\n]{0,300}", bajo)
    if orden and "codifica" in (g := grupos_de(orden[0])) and g & {"baja", "ventana"}:
        p.ve(ROJO, "Al instalarse ejecuta órdenes de PowerShell escondidas", "powershell-oculto")


def _office(p: Pieza, texto: str) -> None:
    if re.search(r"(^|/)Basic/.+\.xml$", p.nombre) and "script:module" in texto:
        import html
        codigo = html.unescape(texto)
        g = grupos_de(codigo.lower())
        if g & {"ejecuta", "baja"} or re.search(r"\bshell\s*\(", codigo, re.I):
            p.ve(NARANJA, "Es una macro de LibreOffice que puede lanzar programas", "macro")
        else:
            p.ve(NOTA, "Es una macro de LibreOffice")
    if p.nombre.endswith(".rels"):
        for tipo, destino in re.findall(r'<Relationship\b(?=[^>]*TargetMode="External")(?=[^>]*Type="[^"]*/(\w+)")(?=[^>]*Target="([^"]+)")', texto):
            if re.match(r"mhtml:|.*!x-usc", destino, re.I):
                p.ve(ROJO, "El documento carga una página de internet con un fallo conocido (CVE-2021-40444)", "mhtml")
            elif tipo in ("attachedTemplate", "oleObject", "frame", "subDocument") and re.match(r"(https?|file|ftp):|\\\\", destino, re.I):
                p.ve(NARANJA, f"Al abrirlo, el documento se baja otro de internet ({destino[:80]})", "plantilla-remota")
    plano = re.sub(r"<[^>]+>", "", texto) if "instrText" in texto or "<f>" in texto or "ddeLink" in texto else ""
    if plano and re.search(r"\bDDE(AUTO)?\b[^\n]{0,200}(cmd|powershell|mshta|\.exe)", plano, re.I) or re.search(r"<ddeLink[^>]+ddeService=\"(cmd|powershell|mshta)", texto, re.I):
        p.ve(ROJO, "El documento ejecuta órdenes al abrirlo (DDE)", "dde")


def macros(padre: Pieza, codigo: str) -> None:
    """Todas las macros de un documento juntas."""
    codigo = PEGAMENTO.sub("", codigo.lower())
    g, solo = grupos_de(codigo), ARRANQUE.search(codigo)
    if re.search(r"^\s*(\w+\s*=\s*|call\s+)?shell[\s(]+[\"'\w(]", codigo, re.M):
        g.add("ejecuta")
    peligro = acciones_de(codigo)
    if solo and (g & {"ejecuta", "memoria"}) and (g & {"baja", "codifica", "ventana", "memoria"}) or peligro:
        padre.ve(ROJO, "Sus macros se ejecutan solas al abrirlo y lanzan órdenes ocultas" if not peligro else peligro[0], "macro")
    elif solo and (g & {"ejecuta", "baja", "memoria"}) or solo and re.search(r"\bdeclare\b[^\n]{0,60}\blib\b", codigo):
        padre.ve(NARANJA, "Sus macros se ejecutan solas al abrirlo y pueden lanzar programas", "macro")
    elif g & {"ejecuta", "baja", "memoria"}:
        padre.ve(NARANJA, "Lleva macros que pueden lanzar programas", "macro")
    else:
        padre.ve(NOTA, "Lleva macros")


HERRAMIENTAS = re.compile(r"\b(powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32|certutil|curl|bitsadmin|forfiles|msiexec|conhost|pcalua|ssh|wmic|finger|explorer)(\.exe)?\b", re.I)


def leer_lnk(d: bytes) -> str:
    """Todo el texto de un acceso directo: destino, argumentos e icono."""
    partes = []
    try:
        marcas, i = struct.unpack_from("<I", d, 20)[0], 76
        if marcas & 1:
            i += 2 + struct.unpack_from("<H", d, i)[0]
        if marcas & 2:
            tam = struct.unpack_from("<I", d, i)[0]
            info = d[i:i + tam]
            donde = struct.unpack_from("<I", info, 16)[0]
            if donde:
                partes.append(info[donde:].split(b"\0", 1)[0].decode("cp1252", "replace"))
            i += tam
        ancho = 2 if marcas & 0x80 else 1
        for bit in (4, 8, 16, 32, 64):
            if marcas & bit:
                n = struct.unpack_from("<H", d, i)[0]
                partes.append(d[i + 2:i + 2 + n * ancho].decode("utf-16-le" if ancho == 2 else "cp1252", "replace"))
                i += 2 + n * ancho
    except struct.error:
        pass
    plano = d.replace(b"\0", b"")
    return " ".join(partes) + "\n" + plano.decode("latin-1")


def _acceso(p: Pieza, d: bytes) -> None:
    texto = leer_lnk(d)
    orden = texto.split("\n", 1)[0]
    bajo = PEGAMENTO.sub("", orden.lower())
    g = grupos_de(bajo)
    herramienta = HERRAMIENTAS.search(orden)
    if herramienta and (g & {"baja", "codifica", "ventana", "memoria_ejecuta", "memoria"} or re.search(r"https?:|\\\\[\w.-]+\\", orden, re.I) or acciones_de(bajo)):
        p.ve(ROJO, f"Es un acceso directo que ejecuta órdenes ocultas con {herramienta[1].lower()}", "acceso-malicioso")
    elif herramienta and herramienta[1].lower() != "explorer":
        p.ve(NARANJA, f"Es un acceso directo que ejecuta {herramienta[1].lower()}", "acceso")
    elif p.nivel:
        p.ve(NARANJA, "Un acceso directo dentro de un comprimido no es normal", "acceso")


INYECTA = ({b"VirtualAllocEx", b"WriteProcessMemory", b"CreateRemoteThread"}, {b"NtUnmapViewOfSection", b"WriteProcessMemory", b"ResumeThread"}, {b"QueueUserAPC", b"WriteProcessMemory", b"VirtualAllocEx"})
CONOCIDAS = re.compile(rb"^(\.text|\.rdata|\.data|\.rsrc|\.reloc|\.pdata|\.idata|\.edata|\.tls|\.bss|\.CRT|CODE|DATA|BSS|\.didat|\.gfids|\.00cfg|_RDATA|\.xdata|\.eh_fram|\.buildid|\.sdata|\.debug.*|/\d+)$")


def _pe(p: Pieza, datos: bytes, ruta) -> None:
    import pefile

    try:
        pe = pefile.PE(str(ruta), fast_load=True) if ruta else pefile.PE(data=datos, fast_load=True)
        pe.parse_data_directories([1])
    except Exception:
        p.ve(NOTA, "Es un programa con la cabecera dañada")
        return
    directorios = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    firmado = len(directorios) > 4 and directorios[4].Size > 0
    if firmado:
        p.ve(NOTA, "Lleva firma digital (no se comprueba quién firma)")
    funciones = {f.name for lib in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) for f in lib.imports if f.name}
    entrada, seccion = pe.OPTIONAL_HEADER.AddressOfEntryPoint, None
    for s in pe.sections:
        if s.VirtualAddress <= entrada < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            seccion = s
    if seccion is not None and not firmado:
        nombre = seccion.Name.strip(b"\0 ")
        lleno = seccion.SizeOfRawData > 4096 and seccion.get_entropy() > 7.2
        if nombre.startswith(b"UPX"):
            p.ve(NOTA, "Está comprimido con UPX")
        elif lleno and len(funciones) < 15 and not (len(directorios) > 14 and directorios[14].Size):
            p.ve(NARANJA, "Lleva el código comprimido o cifrado para que no se pueda mirar", "empaquetado")
    if not firmado and any(all(any(f.startswith(x) for f in funciones) for x in grupo) for grupo in INYECTA):
        p.ve(NOTA, "Puede meter código en otros programas en marcha", "inyeccion")


def contexto(piezas: list[Pieza]) -> None:
    """Señales que solo se ven mirando de dónde sale cada cosa."""
    for p in piezas:
        if p.padre is None:
            continue
        padre = piezas[p.padre]
        if padre.tipo in ("correo", "outlook", "tnef") and p.nombre != "mensaje.html" and any(s.regla == "pide-clave" for s in p.senales):
            p.ve(NARANJA, "Es una página adjunta a un correo que te pide una contraseña: así se roban cuentas", "pagina-que-pide-clave")
        if p.tipo in PELIGRO and p.tipo not in ("python", "shell", "php", "perl", "ruby") and not p.nombre.startswith("macro "):
            a = padre
            while a is not None:
                if a.tipo in ("correo", "tnef", "outlook"):
                    p.ve(NARANJA, "Viene dentro de un correo, y es algo que se ejecuta", "adjunto")
                    break
                a = piezas[a.padre] if a.padre is not None else None
        if p.tipo in EJECUTABLES and padre.tipo in ("pdf", "rtf", "onenote", "ole") and not padre.nombre.lower().endswith((".msi", ".msp", ".mst")) and p.tipo != "java":
            p.ve(NARANJA, "Es un programa metido dentro de un documento", "en-documento")
        if "macrosheets/" in p.nombre and padre.tipo == "zip":
            padre.ve(NARANJA, "Lleva macros de las antiguas (Excel 4), muy usadas para colar virus", "xlm")
