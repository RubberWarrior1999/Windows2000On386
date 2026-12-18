# Compilar y verificar la aplicación portable

La release contiene un ejecutable Windows x64 con Python y Tcl/Tk incluidos.
La compilación de esta entrega utiliza CPython 3.14.7, PyInstaller 6.22.3 y los
hooks 2026.11. Se construye en Windows x64, sin UPX ni cambios a políticas del
sistema. Los medios e imágenes de VM permanecen fuera del paquete.

```text
python -m venv build-env
build-env\Scripts\python -m pip install pyinstaller==6.22.3 pyinstaller-hooks-contrib==2026.11
build-env\Scripts\python build_portable.py
```

El resultado aparece en `../packaging/dist/Windows2000On386-ISO-Builder.exe`.
`build_portable.py` incorpora profiles, patches, Tcl/Tk, pycdlib y sus metadatos
de distribución; conserva licencias. El código utiliza recursos relativos a
`__file__`, que PyInstaller resuelve dentro del paquete extraído temporalmente.

```text
Windows2000On386-ISO-Builder.exe --self-test-report self-test.json
Windows2000On386-ISO-Builder.exe --list-profiles --result-json profiles.json
Windows2000On386-ISO-Builder.exe --source entrada.iso --work trabajo-nuevo --output salida-nueva.iso --result-json resultado.json
```

Sin argumentos se abre la GUI. La comprobación autónoma ejecuta las pruebas
sintéticas existentes, verifica por hash cada receta y abre/cierra una interfaz
oculta para comprobar los recursos de Tk. No inicia una VM. Los resultados de
verificación del medio se distinguen de una instalación limpia, aún pendiente.

El flujo normal sólo abre el selector de la ISO de entrada y comienza la
creación con el parche incluido. Las rutas se crean automáticamente en Descargas.
Las pruebas adicionales cubren la aplicación real de un parche sintético,
rutas únicas, rechazo sin carpetas residuales y cancelación con checkpoint.
Desde CLI, `--source entrada.iso` sin `--work`/`--output` usa el mismo flujo.

Para verificar que no utiliza una instalación externa de Python, ejecuta desde
otra carpeta con PYTHONHOME/PYTHONPATH vacíos y PATH limitado a las carpetas de
Windows; conserva SystemRoot y el directorio temporal. No desinstales Python
ni cambies ajustes del sistema para hacer esa comprobación.

El ejecutable no está firmado. Verifica su SHA-256 con el archivo de hashes
publicado y consulta el origen si tu sistema bloquea su apertura; no desactives
protecciones ni omitas advertencias de seguridad para ejecutarlo.

Consulta CREDITS.md para licencias y sustitución de la biblioteca LGPL.
