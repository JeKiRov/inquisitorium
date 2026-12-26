# Inquisitorium

El ZIP de la captura contiene un archivo llamado `factura.pdf.exe`. El informe muestra el nombre completo, dónde estaba y qué hizo saltar el aviso.

![Análisis de un ZIP de prueba con un ejecutable inofensivo de doble extensión](docs/captura.png)

Inquisitorium analiza archivos y carpetas en Linux. Abre los adjuntos y los comprimidos dentro de un entorno aislado con [Bubblewrap](https://github.com/containers/bubblewrap). Examina cada pieza con ClamAV, reglas de [YARA Forge](https://yarahq.github.io/) y comprobaciones propias, sin ejecutar el contenido.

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

| | |
|---|---|
| **Comprimidos** | zip, 7z, rar, tar, gz, bz2, xz, zst, lz4, lz, cab, arj, cpio. También partidos en trozos |
| **Discos** | iso, img, vhd, vhdx, vmdk, qcow2, vdi, dmg, wim, squashfs |
| **Instaladores** | NSIS, Inno Setup, msi, deb, rpm, apk, AppImage, `.run`, PyInstaller. También el guion con lo que hacen al instalarse |
| **Documentos** | Word, Excel, PowerPoint, OpenDocument, PDF, RTF y OneNote, con sus macros y lo que lleven incrustado |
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
