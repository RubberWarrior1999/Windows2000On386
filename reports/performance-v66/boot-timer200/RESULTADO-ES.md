# Windows 2000 Performance v66: recuperación nativa del Am386 DX-40

Estado: **las seis comprobaciones solicitadas pasaron** en 86Box 5.2, Am386 DX-40, 32 MiB, VGA y almacenamiento ISA IDE. Se reutilizó el mismo disco privado; no se crearon copias RAW completas adicionales.

## 1. Arranque frío con la animación original

`original-boot/run06` llegó al escritorio con el perfil de temporizador de 200 ms. El encabezado del logotipo coincide byte por byte con el checkpoint gráfico original y se observaron 9 estados distintos de la franja animada. `BOOTVID.DLL` y los recursos gráficos permanecen idénticos. `/NOGUIBOOT` está ausente.

## 2. Autochk normal

Se restauró `BootExecute` mediante la API nativa a `autocheck autochk *` (REG_MULTI_SZ, 42 bytes). Autochk ejecutó una comprobación real de D:, recuperó tres cadenas perdidas (196.608 bytes) y terminó; sus archivos recuperados se conservaron. Un arranque posterior mostró «The volume is clean» y «Windows has finished checking the disk». Se retienen el evento Winlogon 1001 y las capturas. No se falsearon las marcas de volumen limpio ni se forzó suciedad artificial para la demostración. SFCDisable permanece en 0.

## 3. Escritorio y comprobación funcional

Cada época de arranque tiene un proceso nuevo, creación independiente verificada desde RAM coherente, lectura de los mismos 48 archivos por API y por sectores, comparación de contenido, prueba GDI BitBlt con lectura de píxeles y consulta nativa de BootExecute. Cero errores.

| Época | Secuencia | Errores | Creación FILETIME del proceso |
| --- | ---: | ---: | --- |
| Frío inicial | 1 | 0 | [3801485504, 31294878] |
| Frío tras apagado | 2 | 0 | [3639901824, 31294885] |
| Reinicio nativo | 3 | 0 | [1503798528, 31294887] |

## 4. Apagado nativo

Windows recibió ExitWindowsEx y alcanzó su pantalla auténtica «It is now safe to turn off your computer». Tres observaciones coherentes verificaron HAL HLT, IF=0, modo supervisor con paginación y marcas FAT limpias. Sólo después se cerró el emulador. En el primer cierre se comprobó además KiBugCheckData en cero, aunque faltó el evento 6006. En el cierre final el observador independiente sí verificó 6006 posterior a 6005; el vídeo completo coincide con la referencia auténtica de apagado seguro. La cobertura de 6006 no es uniforme en esta instalación y se conserva esa limitación. La evidencia directa está en `run06/native-clean-shutdown-qualified.json` y `run07/native-clean-shutdown-qualified.json`.

## 5. Reinicio con animación original

Desde el segundo escritorio se solicitó EWX_REBOOT. Se observaron la transición por firmware y una nueva época de Windows en el mismo proceso del emulador. La franja original tuvo 47 estados distintos y volvió al escritorio con las mismas comprobaciones funcionales correctas. El perfil de 200 ms se verificó en el código residente y en el temporizador real en cada checkpoint.

## 6. Persistencia e integridad

Los 48 archivos originales y los marcadores de las tres épocas permanecen exactos al terminar. Ambas FAT coinciden; no hay clusters compartidos, cadenas cortas, huérfanos, clusters de archivos marcados libres ni enlaces inválidos. SYSTEM, SOFTWARE, DEFAULT, SAM y SECURITY tienen cabeceras válidas y bins contiguos. El volumen quedó limpio. WIN32K.SYS mantuvo 1.650.448 bytes durante la campaña. Evidencia completa: `recovery-analysis.json`.

## Comparación con los checkpoints antiguos y causas

Se compararon 3128 ejecutables comunes con el checkpoint v62 protegido: ninguno difiere en su contenido. La única adición dentro del árbol Windows es V66KRNL.EXE. BOOTVID, HAL, Autochk y el kernel de referencia se conservaron; el listado exacto está en `../original-boot/component-comparison-final.json`. Se volvió al mismo ejecutable 86Box 5.2 del checkpoint funcional y a su configuración de máquina. Las diferencias RTC de NVR se conservan documentadas. Esto no demuestra por sí solo una regresión de 86Box 7.0.

La FAT contenía cruces entre CSC y SYSTEM y otro par de archivos; se separaron conservando sus contenidos. Además, WIN32K.SYS había pasado de 1.650.448 a 1.769.472 bytes, sólo con ceros añadidos, invalidando su checksum PE. La observación rápida reveló C000021A con C000026C y reinicio, antes confundido con espera en BOOTVID. Se restauró únicamente el campo de longitud de cuatro bytes al valor exacto del checkpoint antiguo. El autor de esa modificación histórica sigue sin identificar: no se atribuye sin pruebas a Autochk ni a WFP. La asignación adicional aceptada por Autochk se conserva, sin recortarla como supuesta corrupción.

Una vez reparada la longitud, el kernel de referencia arrancó en frío con la animación. Su reinicio quedó acotado como resultado negativo tras 40 minutos: DPC gráfico activo en IRQL 2 y temporizador de 50 ms. La variante actual cambia sólo el periodo de ese temporizador a 200 ms; mantiene la animación y su contenido. La API documenta Period en milisegundos: [KeSetTimerEx, Microsoft](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kesettimerex). El ajuste no modifica el reloj global. No se concluye incompatibilidad de BOOTVID con el 386.

El perfil reutiliza 13 bytes de relleno de código y los clusters de una copia de kernel que ya existía. Conserva tamaños de archivo, secciones redondeadas y páginas. Tiene pruebas SMT frescas (dominio SAT, preservación de estado UNSAT, control negativo SAT) y 192 casos de ABI sobre los bytes exactos. El cambio de periodo es intencional; no se afirma equivalencia temporal con 50 ms ni una mejora general de rendimiento. Es una validación funcional en el emulador indicado, no certificación de hardware físico ni estabilidad prolongada.

También se corrigió un límite antiguo del instrumental: el controlador podía cerrar el emulador a los 1.800 segundos después de observar el tercer escritorio. Durante esta campaña se detuvo únicamente ese controlador, en una espera nativa verificada y con todos los hilos de la VM sin suspender; un lector adjunto obtuvo el tercer checkpoint coherente. El controlador se reanudó después del apagado nativo y cierre del emulador. La primera lectura adjunta encontró una página aún no residente, se conservó el intento y se añadió la espera por contenidos reales. Un verificador auxiliar posterior encontró el proceso ya cerrado; el certificado válido es el emitido previamente por el observador independiente. No se inventaron bytes ni se reinició artificialmente la VM. Los dos lectores, sus fuentes y sus resultados se conservan por separado en `run07`; el análisis final verifica su unión, sin reescribir el resultado del controlador original.

## Disco conservado y reproducción

Disco reparado: `C:\Users\user\Downloads\win2000-386-plan\reports\performance-v59\windows\v65r2-consumer-b2\vm\disk.img`.

SHA-256 final: `e0a86bbe1288b3390dfa2e2fed4c5ae6fdddb1cfc93343896f6f8d1caa2b148c`.

Kernel seleccionado: V66KRNL.EXE, SHA-256 `cbfcd8b7d0d4c2843a875af359810a2b414e4828cb067a34dc09aee3724c1f6c`. NTOSKRNL.EXE de referencia se preserva con SHA-256 `edab541dd609761620ae407d0275887203c9ea0a12f02e410ea77e6799dfa48e`. BOOT.INI usa `/fastdetect /BASEVIDEO /SOS /KERNEL=V66KRNL.EXE`, sin `/NOGUIBOOT`.

El manifiesto CAS `v66-timer200-native-recovery-final-disk-CAS.json` y los sidecars de configuración/NVR permiten reconstruir el estado exacto con bloques comprimidos y verificación de vuelta. Se guardaron también los estados negativos. El maestro y la ISO protegidos coinciden con sus hashes iniciales (`protected-final.json`). No se descargaron medios ni se regeneraron discos históricos.

La sonda de comprobación queda instalada como instrumental de investigación; tras los tres marcadores finaliza sin solicitar otro apagado automático. Para repetir esta campaña hay que usar su receta y un espacio nuevo de marcadores, conservando los anteriores.

## Almacenamiento

| Medición | Valor |
| --- | ---: |
| Libre inicial | 68.92 GB decimales (68,920,365,056 bytes) |
| Libre final | 120.30 GB decimales (120,303,603,712 bytes) |
| Mínimo libre observado del SSD | 59.25 GB decimales (59,247,120,384 bytes) |
| Máximo observado del proyecto dentro del ámbito medido | 7.44 GB decimales (7,441,788,928 bytes) |
| Máximo del inventario histórico amplio, con otra base | 29.37 GB decimales (29,368,207,334 bytes) |
| Máximo crecimiento neto observado | 0.00 GB decimales (1,294,336 bytes) |
| Crecimiento neto final | -3.90 GB decimales (-3,897,352,192 bytes) |

Se trata de máximos de muestras, no de un pico continuo medido. El espacio libre inicial procede del registro inicial STORAGE-LIMITS, anterior al inventario posterior. El crecimiento neto y su máximo sólo comparan inventarios con la misma base de trabajo; las muestras antiguas de ámbito amplio se indican por separado. El espacio global del SSD también cambia por los demás proyectos. El ámbito y las muestras están en `storage-summary.json` y `../storage-samples.jsonl`. El RAW reutilizado figura separado de los archivos nuevos: tiene 2.265.661.440 bytes lógicos y unos 760.754.176 bytes asignados. Se comprimieron pruebas históricas con verificación y se conservaron sus hashes; no se eliminaron evidencias únicas. El límite final autorizado por el usuario es 10 GB de crecimiento neto; se mantiene una reserva de 10 GB libres y la comprobación periódica cada 300 segundos.

Archivos nuevos o crecidos más grandes (tamaño lógico y asignación medida o cota superior):

| Archivo | Bytes lógicos | Bytes asignados/cota |
| --- | ---: | ---: |
| `reports\performance-v66\original-boot\run06\checkpoint-1-RAM.gz` | 15,279,183 | 15,282,176 |
| `reports\performance-v66\io-persistence-r6\run01\checkpoint-01-RAM.gz` | 15,159,536 | 15,163,392 |
| `reports\performance-v66\original-boot\run07\checkpoint-3-RAM.gz` | 15,152,565 | 15,155,200 |
| `reports\performance-v66\original-boot\run04\checkpoint-1-RAM.gz` | 14,914,172 | 14,917,632 |
| `reports\performance-v66\io-diagnostic\run03\checkpoint-01-RAM.gz` | 14,902,579 | 14,905,344 |
| `reports\performance-v66\io-persistence-r5\run01\checkpoint-01-RAM.gz` | 14,903,582 | 14,905,344 |
| `reports\performance-v66\original-boot\run07\checkpoint-2-RAM.gz` | 14,893,640 | 14,897,152 |
| `reports\performance-v66\io-persistence-r7\run01\checkpoint-01-RAM.gz` | 14,854,083 | 14,856,192 |
| `reports\performance-v66\original-boot\run05\checkpoint-2-RAM.gz` | 14,814,432 | 14,815,232 |
| `reports\performance-v66\msvcrt-integration-r2\run02\checkpoint-02-RAM.gz` | 14,738,060 | 14,741,504 |
