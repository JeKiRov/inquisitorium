# Inquisitorium

Inquisitorium analiza en Linux correos, documentos y archivos comprimidos sin ejecutar su contenido. El informe muestra la ruta hasta el archivo que provocó cada alerta y qué partes quedaron sin revisar.

Para este ejemplo metí un ejecutable inofensivo llamado `factura.pdf.exe` en un ZIP. Con las extensiones ocultas parece un PDF. La alerta señala la doble extensión, aunque eso por sí solo no demuestra que el archivo contenga malware.

![Inquisitorium en Kitty. El informe muestra factura.zip y el ejecutable de doble extensión que contiene](docs/captura.png)

*Captura de mi máquina virtual JeKiRo en VMware con firmas y reglas de prueba. El prefijo `demo` pertenece al entorno de pruebas. Para analizar un archivo, usa `inquisitorium factura.zip`.*

El programa abre los adjuntos dentro de un entorno aislado con [Bubblewrap](https://github.com/containers/bubblewrap). Combina ClamAV, reglas de [YARA Forge](https://yarahq.github.io/) y comprobaciones propias.

## Instalación

Python 3.10 o posterior. En Debian, Ubuntu o Kali, los nombres de algunos paquetes pueden variar según la versión y los repositorios habilitados.

```bash
sudo apt install clamav bubblewrap 7zip 7zip-rar innoextract zstd lz4 lzip pipx
git clone https://github.com/JeKiRov/inquisitorium.git
cd inquisitorium
pipx install .
inquisitorium actualizar
inquisitorium estado
```

La primera actualización descarga las firmas y las reglas. Ejecuta `inquisitorium estado` para comprobar los motores y el aislamiento. Si las firmas de ClamAV tienen más de siete días, el informe no puede salir en verde.

## Uso

```bash
inquisitorium factura.zip
inquisitorium ~/Descargas
inquisitorium correo.eml --html informe.html
inquisitorium factura.zip --json
```

Para abrir un comprimido cifrado existe la opción `--clave`. Ten en cuenta que los argumentos pueden quedar en el historial de la terminal.

## Cómo leer el informe

| Código de salida | Resultado | Qué significa |
|---|---|---|
| 0 | Verde | El análisis terminó sin detecciones. Puede haber amenazas que los motores desconozcan. |
| 1 | Naranja | Hay indicios sospechosos o faltan piezas por revisar. Comprueba el motivo en el informe. |
| 2 | Rojo | Alguna pieza activó una detección. Revisa su ruta, el motivo y el motor que la marcó. |
| 3 | Error | El programa no pudo completar la operación. |

Una extensión engañosa puede provocar una alerta incluso con un archivo inofensivo, como en la prueba de arriba. Si un ZIP queda cerrado por falta de contraseña, el informe indica qué parte no se pudo analizar.

## Formatos

| Tipo | Formatos y contenido |
|---|---|
| **Comprimidos** | zip, 7z, rar, tar, gz, bz2, xz, zst, lz4, lz, cab, arj, cpio. También admite archivos divididos en varios volúmenes |
| **Discos** | iso, img, vhd, vhdx, vmdk, qcow2, vdi, dmg, wim, squashfs |
| **Instaladores** | NSIS, Inno Setup, msi, deb, rpm, apk, AppImage, `.run`, PyInstaller. Incluye los scripts de instalación |
| **Documentos** | Word, Excel, PowerPoint, OpenDocument, PDF, RTF y OneNote, con macros y objetos incrustados |
| **Correos** | eml, mbox, winmail.dat. Si la contraseña del adjunto va escrita en el correo, la usa |

## Privacidad y límites

El análisis habitual es local. Con `--consultar`, Inquisitorium envía las huellas SHA-256 a los servicios que hayas configurado mediante `MALWAREBAZAAR_CLAVE` o `VIRUSTOTAL_CLAVE`. La huella puede identificar un archivo conocido. El contenido se queda en tu equipo.

El análisis estático no muestra lo que ocurre al ejecutar un programa. La presencia de una firma digital tampoco acredita quién lo firmó. Inquisitorium no elimina archivos.

## Pruebas

Desde la raíz del proyecto, en un entorno virtual con las dependencias instaladas:

```bash
python -m pip install .
python -m unittest discover -s tests
```

Las pruebas generan archivos inofensivos y usan reglas de ejemplo. Algunas requieren ClamAV y Bubblewrap. Si quieres comunicar un falso positivo, incluye la huella y el motivo del aviso. Evita adjuntar archivos sospechosos o informes con datos privados.

[Proyecto en JeKiRo](https://jekiro.com/proyectos/inquisitorium) · [Licencia MIT](LICENSE). Las reglas YARA y las firmas de ClamAV tienen sus propias licencias.
