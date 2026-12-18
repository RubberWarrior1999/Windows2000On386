# Windows2000On386 — creador de ISO

## Ejecutable portable

La release de Windows x64 incluye **Windows2000On386-ISO-Builder.exe**. Ábrelo
directamente: no necesitas instalar Python, Tkinter ni paquetes. El intérprete,
la interfaz, pycdlib y las recetas se incluyen en el ejecutable. Es una aplicación
para un anfitrión Windows 10/11 x64, no para ejecutarla dentro de Windows 2000.
No contiene Windows ni una ISO; debes seleccionar tu propio medio admitido.

Pulsa **Elegir ISO original y crear** y selecciona la ISO. No se pide un paquete
de parche, Python, carpetas de trabajo ni un nombre de salida: las 285 recetas
ya están dentro del `.exe`. La app crea automáticamente una carpeta única en
**Descargas / Windows2000On386 / ISO-fecha-identificador**, guarda allí
`Windows2000On386.iso` y conserva `_trabajo` con los checkpoints. Al terminar
muestra la ruta completa. Nunca sobrescribe tu ISO de entrada ni un resultado
anterior. Las opciones de destino y espacio son opcionales.

Se conserva la interfaz de línea de comandos. Añade `--result-json archivo.json`
si necesitas guardar el resultado de un ejecutable sin consola. El comando
`--self-test-report archivo.json` comprueba recursos, GUI y pruebas sintéticas
sin usar medios de Windows. La compilación reproducible está descrita en
BUILD-PORTABLE.md. El paquete de fuentes sigue disponible por separado.

## Ejecutar desde las fuentes

Aplicación para Windows anfitrión moderno, Python 3.10 o posterior con Tkinter.
Abre **Abrir-Windows2000On386.cmd**, pulsa **Elegir ISO original y crear** y
selecciona tu ISO. La carpeta de trabajo y la salida se preparan automáticamente.
Python y Tkinter son requisitos del equipo anfitrión, no del Windows 2000 destino.
Se incluye pycdlib 1.22.0 en código fuente; no hace falta descargar paquetes.

La aplicación comprueba la identidad completa de la entrada, aplica recetas de
compatibilidad, reconstruye los CAB afectados, comprueba todos sus miembros y
crea un medio arrancable con el sector NT original. Lee de nuevo todos los
archivos de la ISO en los espacios ISO9660 y Joliet. La entrada permanece intacta.
La interfaz y la línea de comandos utilizan el mismo motor.
Al actualizar v43, normaliza los nombres internos de CAB que heredaron un
prefijo de caché de hashes, verificando que el contenido siga siendo el componente
exacto del perfil y conservando sus fechas y atributos.

## Medios admitidos

Sólo se admiten estas dos imágenes exactas, no cualquier edición, idioma o
integración denominada «SP4». No se incluyen Windows, claves ni medios de instalación.

| Imagen | Bytes | SHA-256 |
|---|---:|---|
| Original registrada `Windows 2000 (SP4).iso` | 594280448 | `75ae5e4980e074377d3f0c2ab2e82dff0e3f80400da13c8e2d5a1479d2ccda1f` |
| v43 experimental del proyecto | 613883904 | `b7b54cff46ba4a757c3f65923e67b9084da9a66931fd0697750c20883269493e` |

Las recetas se verifican también por SHA-256 antes de aplicarlas. Una ISO o un
componente desconocido provoca un error; no se parchean offsets a ciegas.
Se rechazan entradas y salidas superpuestas y archivos de salida existentes.

La imagen de origen registrada ya incluye `WINNT.SIF` desatendido y políticas
`DriverSigningPolicy=Ignore` y `NonDriverSigningPolicy=Ignore`. Se conserva esa
configuración de la fuente; la app no añade esas políticas ni certifica que sea
una ISO oficial sin modificaciones. No se publica su contenido desatendido en
el paquete de la aplicación.

## Arranque, gráficos y alcance

El perfil conserva la animación original y la selección normal del controlador
de vídeo del sistema instalado. No añade `/NOGUIBOOT`, `/BASEVIDEO` ni profundidad
de 4 bits a ese sistema. Elimina esas imposiciones en opciones de arranque
instalado que estén presentes en los archivos admitidos. Conserva las opciones
originales de `[SetupData]` del instalador en modo texto: el `/noguiboot` que
Windows incluye ahí pertenece a esa fase, no es un requisito permanente del
sistema instalado. No cambia 16 bpp, que significa 65.536 colores.

Integra el kernel de referencia restaurado `edab541d…` con el temporizador de
animación normal de 50 ms; conserva Win32k y Autochk originales de la referencia
recuperada y la variante UP de Kernel32 recuperada. Mantiene las demás recetas
de compatibilidad de v43 y las variantes MP en sus ubicaciones correspondientes.
No integra el temporizador privado de 200 ms limitado a Am386/86Box 5.2, ni los
candidatos v67 que quedaron sin admitir. La composición exacta está publicada en
`profiles/w2k386.json`.

Autochk permanece habilitado. No se añaden cambios para desactivar WFP/SFC,
políticas de firmas, comprobaciones del volumen ni garantías del sistema. No se
conecta ni modifica ningún disco instalado, máquina virtual o registro del host.

**El resultado es experimental.** La verificación del medio comprueba su
construcción e integridad; no certifica instalación limpia, escritorio, vídeo,
apagado o persistencia en hardware físico. Los éxitos anteriores del disco
reparado y sus configuraciones de 86Box no certifican automáticamente esta nueva
ISO. La instalación completa desde esta composición sigue pendiente de validación.

## Espacio, cancelación y recuperación

Reserva predeterminada: 10 GiB libres; presupuesto por construcción: 4 GiB nuevos.
Puedes aumentar la reserva en **Opciones de ejecución**. Se comprueba el espacio
antes y durante las etapas. Los CAB se procesan en memoria por miembros; no se
crean miles de copias temporales de sus archivos.

Cancelar solicita una parada en el siguiente punto seguro, conserva el estado y
los archivos parciales. La aplicación no borra resultados fallidos ni sobrescribe
la ISO original. El archivo `.iso.partial` sólo recibe el nombre final tras la
verificación. `BUILD-STATE.json`, `BUILD.log` y `MASTER-INPUTS.json` conservan la
receta y las identidades necesarias para revisar o reanudar la masterización.

```powershell
py -3 build_iso.py --source "D:\Windows 2000 (SP4).iso" --work "D:\w2k-build-01" --output "D:\Windows2000On386.iso"
py -3 build_iso.py --resume-master "D:\w2k-build-01" --output "D:\nuevo-intento.iso"
py -3 build_iso.py --list-profiles
py -3 -c "import sys,unittest;sys.path.insert(0,'vendor');unittest.main(module='test_builder',verbosity=2)"
```

Para usar también las rutas automáticas desde la línea de comandos basta:

```text
Windows2000On386-ISO-Builder.exe --source "D:\Windows 2000 (SP4).iso"
```

El destino predeterminado es Descargas. `--destination` permite elegir otra
carpeta padre de forma opcional; la app sigue creando una ejecución única.

La reanudación verifica el perfil, la ISO original, el mapa de archivos, el sector
de arranque y cada sustitución preparada. Sólo reanuda la creación del medio,
sin ejecutar de nuevo los parches. Exige una salida nueva. La reanudación tiene
control de reserva de espacio; el presupuesto de crecimiento se aplica al flujo
de construcción completo. Conserva el espacio necesario para los temporales.

Consulta `PORTABLE-VALIDATION.json` para esta actualización y `VALIDATION.json`
para la validación anterior del medio. Consulta `CREDITS.md` para
las referencias y licencias. Proyecto: https://github.com/RubberWarrior1999/Windows2000On386
