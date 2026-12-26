# Inquisitorium

Inquisitorium analiza en Linux correos, documentos, apps y archivos comprimidos sin ejecutar su contenido. El informe muestra la ruta hasta el archivo que provocó cada alerta y qué partes quedaron sin revisar.

También reconoce los correos y los enlaces que se hacen pasar por Correos, Hacienda, la DGT o un banco, y puede quedarse vigilando la carpeta de descargas.

Para la prueba guardé un texto inofensivo como `factura.pdf.exe` y lo comprimí. ClamAV marcó el ZIP, pero al analizar el archivo por separado no saltó la alerta. El informe indica qué motor ha dado el aviso y qué parte del archivo ha señalado.

![Inquisitorium muestra que solo ClamAV marcó factura.zip y explica cómo revisar una posible falsa alarma](docs/captura.png)

*Captura de Kitty en mi máquina virtual JeKiRo de VMware. Ejecuté `inquisitorium factura.zip` con ClamAV y 5.088 reglas YARA. El resultado puede cambiar cuando se actualicen las firmas.*

El programa abre los adjuntos dentro de un entorno aislado con [Bubblewrap](https://github.com/containers/bubblewrap). Combina ClamAV, reglas de [YARA Forge](https://yarahq.github.io/) y comprobaciones propias.

## Instalación

Python 3.10 o posterior. Los nombres de algunos paquetes pueden variar según la versión y los repositorios habilitados.

```bash
# Debian, Ubuntu o Kali
sudo apt install clamav bubblewrap 7zip 7zip-rar innoextract zstd lz4 lzip pipx libnotify-bin

# Arch
sudo pacman -S clamav bubblewrap 7zip innoextract zstd lz4 lzip python-pipx libnotify
```

```bash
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

Para abrir un comprimido cifrado usa `--pedir-clave`, que te la pregunta sin mostrarla. También existe `--clave`, pero los argumentos pueden quedar en el historial de la terminal.

### Correos y enlaces que suplantan

Guarda el correo como `.eml` (o `.msg` si usas Outlook) y pásaselo. Inquisitorium compara quién dice ser con el dominio desde el que escribe, mira adónde llevan de verdad los enlaces y si el mensaje te pide la contraseña. Para el rojo hacen falta dos pistas de distinto tipo. Con una sola, sale en naranja.

Si solo tienes el enlace de un SMS, pregunta por él. No lo visita:

```bash
inquisitorium enlace https://correos.es.paquete-retenido.top/pago
```

```
  NARANJA    No entres. Tiene pinta de engaño.

  Lo que manda es:  paquete-retenido.top
  Usa el nombre de Correos, pero su dominio es paquete-retenido.top
```

### Vigilar las descargas

```bash
inquisitorium vigilar
inquisitorium vigilar ~/Descargas --apartar
```

Revisa cada archivo nuevo cuando termina de bajar y te avisa en el escritorio si algo no está limpio. Con `--apartar` mueve los rojos a una carpeta propia, donde no se pueden abrir por error. Sin esa opción no toca nada.

### Apps y extensiones

En un `.apk` o en una extensión del navegador, el informe dice en claro qué permisos pide: leer tus SMS, ver tu ubicación, cambiar todo lo que ves en cualquier web. Pedir permisos no es malicioso. La combinación típica de los troyanos bancarios, SMS con accesibilidad y ventanas encima de otras apps, sale en naranja.

## Cómo leer el informe

| Código de salida | Resultado | Qué significa |
|---|---|---|
| 0 | Verde | El análisis terminó sin detecciones. Puede haber amenazas que los motores desconozcan. |
| 1 | Naranja | Hay indicios sospechosos o faltan piezas por revisar. Comprueba el motivo en el informe. |
| 2 | Rojo | Alguna pieza es maliciosa o engañosa. El informe separa los dos casos y dice qué hacer. |
| 3 | Error | El programa no pudo completar la operación. |

### Falsas alarmas

Los motores de firmas se equivocan. ClamAV ha llegado a marcar como troyano un ZIP de prueba mío que era inofensivo. Por eso el informe dice quién acusa y si alguien más lo confirma:

| En el informe | Qué quiere decir |
|---|---|
| Malicioso | Coinciden dos fuentes, o la huella está en una colección de virus. |
| Malicioso según ClamAV, o según YARA | Lo dice un solo motor. Puede ser una falsa alarma. |
| Malicioso por lo que hace | Lo dicen las comprobaciones propias. El motivo explica qué han visto. |
| Engañoso | Se hace pasar por otra cosa. No demuestra que lleve malware. |

Cuando acusa un motor solo, el resultado sigue siendo rojo, porque también puede tener razón. El informe añade un apartado con lo que se sabe: qué dice el otro motor, si marca el comprimido entero o algo de dentro, cómo pedir otra opinión con la huella y dónde avisar para que lo corrijan. Con `--json`, ese caso lleva `"sin_confirmar": true`.

Que los demás no digan nada tampoco demuestra que un archivo sea inofensivo. Si no lo esperabas, bórralo.

Una extensión engañosa puede provocar una alerta incluso con un archivo inofensivo, como en la prueba de arriba. Si un ZIP queda cerrado por falta de contraseña, el informe indica qué parte no se pudo analizar.

## Formatos

| Tipo | Formatos y contenido |
|---|---|
| **Comprimidos** | zip, 7z, rar, tar, gz, bz2, xz, zst, lz4, lz, cab, arj, cpio. También admite archivos divididos en varios volúmenes |
| **Discos** | iso, img, vhd, vhdx, vmdk, qcow2, vdi, dmg, wim, squashfs |
| **Instaladores** | NSIS, Inno Setup, msi, deb, rpm, AppImage, `.run`, PyInstaller. Incluye los scripts de instalación |
| **Apps** | apk, extensiones de Chrome y Firefox (crx, xpi), aplicaciones Electron (asar) |
| **Documentos** | Word, Excel, PowerPoint, OpenDocument, PDF, RTF y OneNote, con macros y objetos incrustados |
| **Correos** | eml, msg, mbox, winmail.dat. Si la contraseña del adjunto va escrita en el correo, la usa |

## Privacidad y límites

El análisis habitual es local. Con `--consultar`, Inquisitorium envía las huellas SHA-256 a los servicios que hayas configurado mediante `MALWAREBAZAAR_CLAVE` o `VIRUSTOTAL_CLAVE`. La huella puede identificar un archivo conocido. El contenido se queda en tu equipo.

El análisis estático no muestra lo que ocurre al ejecutar un programa. La presencia de una firma digital tampoco acredita quién lo firmó. Inquisitorium no elimina archivos.

La lista de suplantaciones cubre organismos, bancos, repartidores y servicios frecuentes en España. Un correo que imite a una empresa que no está en ella puede pasar sin aviso. Que un enlace sea oficial tampoco significa que el mensaje que lo trae sea de fiar.

Si has caído en un engaño o tienes dudas, el [017 de INCIBE](https://www.incibe.es/linea-de-ayuda-en-ciberseguridad) atiende gratis todos los días de 8 a 23.

## Pruebas

Desde la raíz del proyecto, en un entorno virtual con las dependencias instaladas:

```bash
python -m pip install .
python -m unittest discover -s tests
```

Las pruebas generan archivos inofensivos y usan reglas de ejemplo. Algunas requieren ClamAV y Bubblewrap. Si quieres comunicar un falso positivo de las comprobaciones propias, abre una incidencia con la huella y el motivo del aviso. Los de ClamAV se comunican en [su página](https://www.clamav.net/reports/fp). Evita adjuntar archivos sospechosos o informes con datos privados.

[Proyecto en JeKiRo](https://jekiro.com/proyectos/inquisitorium)

[Licencia MIT](LICENSE). Las reglas YARA y las firmas de ClamAV tienen sus propias licencias.
