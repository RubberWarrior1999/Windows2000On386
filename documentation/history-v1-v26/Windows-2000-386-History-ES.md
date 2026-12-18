# Windows 2000 USP5.1 sobre 80386: historial técnico v1–v26

Documentación retrospectiva del 7 al 14 de octubre de 2026. Corte: ISO v26, creada el 14 de octubre a las 00:49 EDT (04:49 UTC). Las fechas de los registros del invitado, a veces 1992, no se toman como fechas reales. Este trabajo documental se hizo leyendo archivos existentes: no se inició, pausó ni modificó la VM.

## Alcance, resultados y lectura de la evidencia

Se consiguió un escritorio Windows 2000 SP4/USP5.1 con CPU 80386-D1 en 86Box. El recorrido requirió iteraciones sucesivas y reparaciones sobre copias de una instalación existente. También se consiguió arrancar esa instalación en Supermicro 370SLM con Mendocino y Samuel, y se confirmó físicamente teclado, Microsoft InPort, PS/2 y Microsoft serie. Esto no certifica todas las placas, todos los periféricos, todos los servicios instalados ni una instalación limpia de v26.

El historial separa cinco estados: candidato estático, sitio validado y compilado, prueba offline aprobada, observación de ejecución y confirmación física del usuario. Un registro de candidatos no es un parche aplicado. Una prueba de un opcode no equivale a ejecutar íntegramente el driver. Un aviso «GUI mode Setup has finished» no prueba escritorio sano ni arranque posterior. Los informes escritos al construir una versión pueden decir «no arrancada» aunque otros informes posteriores documenten su ejecución: no se sustituye esa cronología por una única etiqueta.

La reconstrucción se apoya en 30 manifiestos canónicos de kernel de v3–v11 y v14–v19, informes de construcción/diagnóstico, scripts, catálogos, historiales JSONL y confirmaciones humanas de este chat. No es una transcripción literal de todos los turnos. Se conserva la evidencia original seleccionada en source-evidence.zip y su índice de hashes. Los binarios comerciales, RAM y discos se referencian por ruta/hash, sin duplicarlos en este paquete documental.

## Cómo consultar los anexos

- `sites-unique.csv`: todos los sitios distintos por módulo, SHA-256, RVA, bytes y dominio; incluye offset de archivo comprobado, primera/última iteración de manifiesto y kernels que los admiten.
- `sites-history.csv.gz`: cada registro compilado de cada manifiesto conservado. Las repeticiones entre UP/MP o iteraciones no son nuevos fallos.
- `CATALOGUE-SITES.md` e `index.html`: catálogo legible y buscador local por módulo, instrucción o dirección.
- `kernel-metadata.json`: hooks, rutas #UD/#PF, thunks CR4/COW/animación, hashes, tamaños, contadores y relocación de cada kernel. Los bytes completos de las implementaciones están en los scripts/manifiestos/ensamblador archivados cuando se conservaron.
- `direct-patches.csv/json`: bytes antes/después y offsets de los desvíos directos de loader/kernel/LSASRV/SFC. Es una tabla de sitios de control, no un diff byte a byte de secciones PE/CAB completas; los cambios estructurales están en los constructores/manifiestos.
- `iso-manifest.csv/json`: identidad de los medios y variantes de disco v1–v26. v22/v23 reutilizaron ISO v21.
- `rejected-manifest-records.json`: sitios rechazados por el constructor. Los contextos no resueltos, exclusiones y auditoría completa se conservan además en el ZIP; esta lista no sustituye toda esa auditoría.
- `source-index.json` y `source-evidence.zip`:  fuentes seleccionadas con hash original y hash del texto UTF-8 archivado, con claves de producto redactadas. No es un kit autónomo con todas las dependencias/binarios necesarios para construir Windows.

## Fuente y hardware

Fuente: `C:\Users\user\Downloads\Windows 2000 (SP4).iso`, 594280448 bytes, SHA-256 `75ae5e4980e074377d3f0c2ab2e82dff0e3f80400da13c8e2d5a1479d2ccda1f`. Aunque su nombre dice SP4, los archivos muestran USP 5.1.2195.24 060712 y revisiones mezcladas. NTOSKRNL/NTKRNLMP son 5.0.2195.7376; HAL Standard PC 5.0.2195.6655; NTDLL 5.0.2195.7027; KERNEL32 5.0.2195.7135; WIN32K UNIPROC 5.0.2195.7397. La identidad operativa se fija por SHA-256 y cabecera PE, no solo por nombre o versión.

Configuración inicial: Am386DX40+387, una CPU, 32 MiB, ASUS ISA-386C, VGA ISA, IDE ISA, recompilador desactivado y reloj sin sincronización. El primer HDD fue de 2016 MiB; después se creó una partición de 2048 MiB exactos con FAT16. Las placas y vídeo se modificaron durante las pruebas: no se atribuyen todas las medidas al mismo hardware. Más adelante se documentaron c747/Cirrus, ATC1762/Am5x86 y Supermicro 370SLM con 128 MiB/Mendocino o Samuel.

Se reutilizaron ideas y pruebas de NT4 y Me; no sus offsets, kernels o estructuras sin verificación. El ejemplo XP/486 se usó después para comparar las fuentes de recuperación. No se extrapola ningún éxito en 86Box a hardware físico ni a SMP.

Ejecutable 86Box 5.2 build 8000: `emulator52/86Box.exe`, SHA-256 `3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9`. El arreglo UART preparado se describe aparte y no sustituyó ese ejecutable.

## Convención de direcciones y clases de modificación

RVA es relativo a la imagen PE cargada; VA = base real + RVA. El offset de archivo se obtiene de las secciones PE, no se supone igual al RVA. Un offset absoluto de ISO depende de su versión y de la ubicación de su archivo. Una VA tomada de un volcado no es portable a otra carga. Los 56736 registros históricos de este catálogo tienen offset de archivo calculado contra un binario fuente cuyo SHA-256 y bytes de instrucción se verificaron durante esta documentación.

Hay tres tipos de intervención distintos: modificación directa de loader/kernel/DLL, cobertura de una instrucción original mediante el shim #UD, y cambios de registro/INF/arranque/hardware. AFD, TCPIP, WIN32K, KSecDD, TxfAux y update se mantuvieron normalmente como binarios originales: sus sitios se admiten desde el kernel modificado. No es correcto describir todos esos archivos como si sus opcodes hubieran sido reemplazados in situ. Los cambios de asociación PCI/ratón tampoco son parches de instrucciones 486.

## Cronología por iteración

### v1 — Admisión de CPU en SETUPLDR

Se cambió únicamente el opcode en el offset de archivo 0x1F2C6: 74 0B → EB 0B (JE → JMP). El byte correspondiente de la ISO está en 0x0BD512C6. Se conservó el medio original; se comprobaron ambos árboles ISO/Joliet y exactamente un byte diferente. Pasaron 524 casos de detector/rama. La VM independiente Am386DX40+387/32 MiB/ASUS ISA-386C llegó a cargar archivos de Setup. Luego quedó en Starting Windows 2000: el kernel MP llamó a KeBugCheckEx(0x5D,0x386,0,0,0). El primer prototipo usó un disco auxiliar GRUB4DOS con su corrección ATAPI BSWAP y 532 casos propios; esos casos no son pruebas del kernel Windows 2000.

Evidencia: [reports/iteration1-iso.json](../../reports/iteration1-iso.json) · [reports/startup-diagnosis.json](../../reports/startup-diagnosis.json)

### v2 — Rechazo de familia en el kernel MP

NTKRNLMP cambió 75 0F → EB 0F en RVA/offset 0x15742E. Se recalculó el checksum PE en 0x128 (0x1A2D9A → 0x1A2E10), comprobando 2048 casos y el CAB por descompresión. Se superó el rechazo, pero apareció LOCK XADD en VA 0x804DC69B (RVA 0xDC69B), seguido de PHASE0_EXCEPTION 0x78 y excepciones anidadas al ejecutar XADD en la ruta de bugcheck. La pantalla inmóvil no significaba que el loader siguiera siendo el único problema.

Evidencia: [reports/iteration2-iso.json](../../reports/iteration2-iso.json) · [reports/iteration2-diagnosis.json](../../reports/iteration2-diagnosis.json)

### v3 — Primer shim #UD residente

Se construyeron los kernels UP y MP con manejador restringido para XADD/CMPXCHG de 32 bits, BSWAP e INVLPG mediante recarga CR3. El código se situó antes de .reloc para sobrevivir al recorte del loader; se conservaron estados y fallos nativos. Pasaron 7484 casos. La instalación superó el XADD inicial; el siguiente rechazo fue NTDLL RVA 0x8006, F0 0F B1 51 04, en modo usuario. La captura llegó a registrar 97113 XADD, 44554 CMPXCHG y 2736 vaciados TLB: contadores de ejecución, no casos de prueba.

Evidencia: [reports/iteration3-shim-tests.json](../../reports/iteration3-shim-tests.json) · [installer-v3/ntoskrnl.exe.manifest.json](../../installer-v3/ntoskrnl.exe.manifest.json)

### v4 — Modo usuario y drivers por identidad

Se añadieron NTDLL, KERNEL32 y CSRSRV a base preferida y NTFS, VIDEOPRT y VGA a través de la lista de módulos. Se corrigió la obtención del ESP de usuario, se verificaron permisos de código/operandos y se preservó un marco de 128 bytes en el primer rechazo. Una espera de teclado en SETUPDD se distinguió de un fallo del kernel. Se preparó una partición FAT16 de exactamente 2048 MiB; el formato falló después en AUTOFMT RVA 0x961D, LOCK CMPXCHG.

Evidencia: [reports/iteration4-keyboard-wait.json](../../reports/iteration4-keyboard-wait.json) · [reports/iteration4-format-fault.json](../../reports/iteration4-format-fault.json)

### v5 — Formateador AUTOFMT

Se admitieron 25 sitios de AUTOFMT; UFAT, UNTFS, ULIB y FMIFS no mostraron esas instrucciones en la auditoría citada. Pasaron 11662 casos UP+MP. El formato FAT16 de 2048 MiB terminó y Setup pasó a la lista/copia de archivos. El siguiente rechazo fue AUTOCHK RVA 0x790A. Una nota inicial dice 26 candidatos; el recuento validado posterior es 25, tras excluir una coincidencia de datos.

Evidencia: [reports/iteration5-shim-tests.json](../../reports/iteration5-shim-tests.json) · [reports/iteration5-formatter-runtime.json](../../reports/iteration5-formatter-runtime.json)

### v6 — AUTOCHK y despacho equilibrado

Se añadieron los 25 sitios válidos de AUTOCHK y búsquedas equilibradas por RVA. Se excluyó el falso BSWAP ECX en RVA 0x2134 porque era parte de un DWORD reubicable. La copia de archivos terminó, pero HIVESYS.INF quedó en reintento de #PF: VA 0x804DB57B, operando 0xE100EE4C, PTE 0x003E6861. El shim exigía RW físico y MmAccessFault devolvía éxito sin cambiarlo. Se preservó la VM antes de corregirla.

Evidencia: [reports/iteration6-hivesys-livelock.json](../../reports/iteration6-hivesys-livelock.json) · [reports/iteration6-checkpoint.json](../../reports/iteration6-checkpoint.json)

### v7 — PTE MP y arranque del disco instalado

Para direcciones de supervisor del kernel MP se admitió la combinación presente+Write software+Dirty sin RW hardware, excluyendo COW/prototype; no se escribieron PDE/PTE. Pasaron 12276 casos y 384 comprobaciones específicas. La construcción de hives avanzó. El retorno al instalador se corrigió cambiando MENU.LST a root(hd0,0)/chainloader +1 en el auxiliar, preservando NTLDR/BOOT.INI. El kernel UP v7 cargó desde WINNT.1; después apareció STOP 1E/C000001D en KSecDD RVA 0xA013.

Evidencia: [reports/iteration7-native-pte-evidence.json](../../reports/iteration7-native-pte-evidence.json) · [reports/v7-installed-boot-correction/verification.json](../../reports/v7-installed-boot-correction/verification.json) · [reports/v7-installed-bsod-15988/bugcheck-analysis.json](../../reports/v7-installed-bsod-15988/bugcheck-analysis.json)

### v8 — KSecDD

Se cubrieron CMPXCHG RVA 0xA013 y XADD RVA 0xA69F de KSecDD por identidad exacta; el archivo del driver no cambió. Pasaron 12724 casos. Una copia preservada arrancó con shim v8 verificado, pero después falló WIN32K RVA 0x73D63, LOCK XADD. Una lectura secundaria de CR4 durante el diagnóstico sobrescribió los datos globales del bugcheck: se distinguieron causa inicial y cascada.

Evidencia: [reports/iteration8-ksec-catalog.json](../../reports/iteration8-ksec-catalog.json) · [reports/v8-installed-bsod-8788/bugcheck-analysis.json](../../reports/v8-installed-bsod-8788/bugcheck-analysis.json)

### v9 — WIN32K y CR4 diagnóstico

Se incorporaron 48 sitios de WIN32K (43 XADD, 2 CMPXCHG, 3 BSWAP). Dos lecturas CR4 por kernel se desviaron a thunks que devuelven EAX=0 solo en familia 3 y ejecutan la lectura original en otras familias. UP: 0x21668/0x30B8F; MP: 0x2289E/0x32A07. Pasaron 14484 casos del shim y 1024 CR4. Después hubo C0000135/WINSRV: el archivo existía, pero se descubrió una variante UP de KERNEL32 con CMPXCHG en 0xB609 frente al LOCK CMPXCHG de la otra variante en 0xB608.

Evidencia: [reports/iteration9-win32k-catalog.json](../../reports/iteration9-win32k-catalog.json) · [reports/iteration9-cr4-tests.json](../../reports/iteration9-cr4-tests.json) · [reports/v9-setup-restarted-23280/setup-restart-analysis.json](../../reports/v9-setup-restarted-23280/setup-restart-analysis.json)

### v10 — Variantes UP y copia al escribir

Se añadió cobertura de variantes instaladas y un wrapper restringido de MmAccessFault para privatizar páginas COW de usuario mediante el administrador nativo. No se simula globalmente CR0.WP ni se editan PTE a ciegas. Pasaron 16892 casos. Se observó Setup gráfico Please wait y se superó el error WINSRV anterior. Permanecieron excepciones CMPXCHG8B en NTDLL; la integridad de código residente WINTRUST/MSVCRT y otras DLL se contrastó para no atribuir lentitud a corrupción sin evidencia.

Evidencia: [reports/iteration10-status.json](../../reports/iteration10-status.json) · [reports/iteration10-cow-tests.json](../../reports/iteration10-cow-tests.json) · [reports/iteration10-indirect-integrity.json](../../reports/iteration10-indirect-integrity.json)

### v11 — CMPXCHG8B de NTDLL y LSASS

La excepción de LSASS en 0x77FBB232 se identificó como LOCK CMPXCHG8B [EBP]. Se admitieron tres sitios exactos de NTDLL: VA 0x77FBB1F4/216/232, RVA 0x3B1F4/0x3B216/0x3B232. Se corrigió también el ciclo de escritura de comparación fallida. La revisión final pasó 18580 casos y mantuvo LSASS vivo, con los eventos LSA_RPC_SERVER_ACTIVE y SC_AutoStartComplete señalados. Versiones anteriores a la corrección de escritura se conservan separadas en los informes before-writeback.

Evidencia: [reports/iteration11-lsass-fix.json](../../reports/iteration11-lsass-fix.json) · [reports/iteration11-cx8-catalog.json](../../reports/iteration11-cx8-catalog.json)

### v12 — Control LFH desactivado

Se mantuvo el kernel v11 y se cambió UseLowFragHeap de 1 a 0 en la copia y HIVESFT.INF. Fue una prueba de política, no otra ampliación del shim. LSASS usó heap clásico y no hubo CX8 emulado en la captura comparada. La comparación respalda el mecanismo LFH/CX8, sin probar un aumento de velocidad global ni finalización.

Evidencia: [reports/iteration12-lfh-off.json](../../reports/iteration12-lfh-off.json) · [reports/lsass-lfh-selection/report.json](../../reports/lsass-lfh-selection/report.json)

### v13 — LFH condicionado a CX8 real

Se conservó el opt-in del registro y se modificó LSASRV: hook RVA 0x359C3, thunk 0x6E560; solo solicita LFH si el opt-in está activo y SharedUserData[0x7FFE0276] anuncia CX8 real. Se retiró únicamente la relocación del operando desplazado en RVA 0x359C5 y se usó call/pop para el dato de módulo. Pasaron 144 casos en tres bases. Kernel v11 intacto. Después de alcanzar el último catálogo SVCPACK se produjo una excepción de SHLWAPI en 0x70AAB2DD, LOCK CMPXCHG, que motivó v14.

Evidencia: [installer-v13/lfh-policy.json](../../installer-v13/lfh-policy.json) · [reports/iteration13-wait-followup.json](../../reports/iteration13-wait-followup.json)

### v14 — DLL de Setup y CMPXCHG fallido

Se auditaron 1010 PE/797 DLL y se validaron 1142 sitios en 22 registros de variantes. Se incorporó SHLWAPI y se corrigió el ciclo de escritura de CMPXCHG fallido, manteniendo la política LSASRV de v13. Pasaron 34140 casos. v14 alcanzó Installing Devices (primera observación 10 de octubre 00:56:38 EDT), pero después cayó en AFD RVA 0x125E6, LOCK XADD. Se recuperó además una excepción histórica de services.exe en ESENT RVA 0x60F4D, LOCK XADD, fuertemente vinculada al error de configuración de seguridad, aunque sin una pila completa.

Evidencia: [reports/iteration14-summary.json](../../reports/iteration14-summary.json) · [reports/v14-security-20261010T0647/diagnostico.md](../../reports/v14-security-20261010T0647/diagnostico.md)

### v15 — Primera ampliación preventiva de drivers

La auditoría preservó 790 imágenes únicas, 130 SYS PE instalados y candidatos que debían validarse. Se incorporaron 2014 sitios de 37 imágenes, incluidos AFD 0x125E6, los 52 ESENT revisados y TCPIP CMPXCHG8B 0x148B9. Se amplió realmente la selección del constructor y se equilibró el despacho de drivers. Pasaron 67344 casos. Una segunda BSOD de AFD en RVA 0x1166D demostró que la alcanzabilidad estática anterior había omitido una ruta real.

Evidencia: [reports/iteration15-summary.json](../../reports/iteration15-summary.json) · [reports/v15-bsod-20261011T1408/diagnostico.md](../../reports/v15-bsod-20261011T1408/diagnostico.md)

### v16 — Cobertura ampliada y pruebas por cada sitio

Se añadieron 188 sitios de 16 imágenes; AFD quedó con 276 instrucciones canónicas cubiertas. Se revisaron alias de prefijos, solapamientos y 13 contextos no resueltos; no se convirtieron datos en código. Pasaron 71060 casos iniciales y 87980 casos adicionales de todos los 2323 sitios de 43 imágenes de drivers en ambos kernels, además de 33 casos de características. Se impuso una comprobación de matriz ligada a los hashes de futuras ISOs. Al habilitar el logo se observó saturación DPC de BOOTVID: 118/120 muestras dentro del dibujo, período solicitado 50 ms.

Evidencia: [reports/iteration16-informe.md](../../reports/iteration16-informe.md) · [reports/iteration16-pruebas-drivers.md](../../reports/iteration16-pruebas-drivers.md) · [reports/v16-bootvid-investigation-20261011T2009/diagnostico.md](../../reports/v16-bootvid-investigation-20261011T2009/diagnostico.md)

### v17 — Logo conservado con animación de 200 ms

Se cambió solo el período periódico de 50 a 200 ms, no el retardo inicial ni el logo. Pasaron 157760 casos, incluidos 384 de animación. El período residente se comprobó y las muestras mostraron ejecución fuera de BOOTVID. El asistente apareció a las 05:01 EDT del 12 de octubre tras SP-FD72D.CAT. Más tarde fallaron MSDTC/dllhost/setup en TxfAux, y update.exe; los drivers SYS no cubrían automáticamente estos EXE/DLL. También se documentaron errores Indeo/WMI, timeouts y restauración del kernel en disco. GUI mode Setup has finished no implicó escritorio sano ni siguiente arranque correcto.

Evidencia: [reports/iteration17-informe.md](../../reports/iteration17-informe.md) · [reports/v17-first-wizard-observation.json](../../reports/v17-first-wizard-observation.json) · [reports/v17-setup-final-error-20261013T0402/diagnostico.md](../../reports/v17-setup-final-error-20261013T0402/diagnostico.md)

### v18 — TxfAux, update, SP4.CAB y ensayo SFC

Se agregaron 159 sitios TxfAux (134 LOCK XADD/25 LOCK CMPXCHG) y 13 sitios de tres update.exe extraídos sin ejecutarlos de seis paquetes. Se reconstruyó SP4.CAB: dos kernels reemplazados y otros 156 miembros idénticos. Se ensayó una política SFC privada limitada por SHA-256; no era una firma Microsoft ni una aceptación global de WinVerifyTrust. Pasaron 175334 casos offline, pero la validación de instalación/confianza quedó pendiente. Al reanudar la copia cayó TCPIP RVA 0x45BAD, que ya estaba catalogado: el despachador consultaba una lista de arranque obsoleta.

Evidencia: [reports/iteration18-informe.md](../../reports/iteration18-informe.md) · [reports/v18-bsod-20261013T0520/diagnostico.md](../../reports/v18-bsod-20261013T0520/diagnostico.md)

### v19 — Lista activa de módulos y fallo de Winlogon

Se dio prioridad a PsLoadedModuleList, con respaldo a KeLoaderBlock si la lista activa no estaba preparada o no contenía el módulo. Pasaron 175358 casos, con 24 casos adicionales de coexistencia de listas. Se verificó el shim residente. Después hubo C000021A: Winlogon terminó con estado 0x80. No se recuperó la instrucción interna causante. Un control con kernel v19, SP4.CAB corregido y SFC original mantuvo Winlogon/LSASS/Services vivos y llegó a Explorer/RunOnce. Esto implicó fuertemente la modificación SFC, sin una traza que localizara su fallo exacto.

Evidencia: [reports/iteration19-dispatch-fix.md](../../reports/iteration19-dispatch-fix.md) · [reports/iteration19-winlogon-diagnosis.md](../../reports/iteration19-winlogon-diagnosis.md)

### v20 — Retirada de la política SFC experimental

La ISO partió de v19 y reemplazó únicamente I386/SFC.DL_ por SFC original. Se conservaron los kernels v19 y SP4.CAB corregido. El control continuó tareas MDAC/RunOnce sin el bugcheck previo. No se declara que las firmas de los kernels modificados sean aceptadas ni que SFC quede resuelto universalmente; la política propia ya no forma parte del medio más reciente.

Evidencia: [reports/iteration20-iso.json](../../reports/iteration20-iso.json) · [reports/iteration19-sfc-control.json](../../reports/iteration19-sfc-control.json)

### v21 — IDE PCI, ISA e InPort

Se añadieron INTELIDE/PCIIDE e INPORT al disco, servicios y asociaciones críticas derivadas de MSHDC.INF; 190 valores y 36 IDs se comprobaron con preservación semántica y libhivex independiente. PCIIDEX ya estaba presente; no bastaba con copiar miniports. TXTSETUP/DOSNET/HIVESYS incluyeron copia/servicios e INPORT.SY_. La ruta ISA/ATAPI se conservó. La preparación mantuvo ATC1762/Am5x86/logibus. Un ensayo posterior Mendocino/370SLM siguió dando 7B: la simple presencia de los IDE no resolvía la enumeración del bus.

Evidencia: [reports/iteration21-notas.md](../../reports/iteration21-notas.md) · [reports/v21-mendocino-stop7b-20261013T1853Z/diagnostico.md](../../reports/v21-mendocino-stop7b-20261013T1853Z/diagnostico.md)

### v22 — Prueba de ruta BIOS/ARC

Fue una nueva copia/configuración de disco, no una ISO nueva: reutilizó ISO v21. Se probó ruta multi(0)disk(0)rdisk(1)partition(1) para aislar el auxiliar y la firma ARC con ide_pci. El disco principal inicial era idéntico al origen. El manifiesto de preparación no acredita por sí solo un arranque exitoso.

Evidencia: [reports/iteration22-portable-boot.json](../../reports/iteration22-portable-boot.json)

### v23 — Disco autoarrancable y escritorio en 386

También reutilizó ISO v21. Se puso Windows como único maestro IDE 0:0; se añadieron NTLDR, NTDETECT y BOOT.INI en la raíz, código MBR en los primeros 440 bytes y marca activa, preservando firma y tabla restante. El usuario aportó la captura de escritorio y Propiedades con Windows 2000 SP4/80386-D1/~32 MiB. Esto acredita el hito de escritorio en esa instalación reparada; no una instalación limpia reproducida desde la ISO final. El ratón aún fallaba.

Evidencia: [reports/iteration23-self-boot.json](../../reports/iteration23-self-boot.json)

### v24 — PCI.SYS disponible y Start=0

Se copió PCI.SYS y activó Services\PCI\Start=0 en ambos ControlSets; la ISO también cambió su copia de TXTSETUP y HIVESYS. InPort se eligió como prueba explícita en vez de confundirlo con Logitech bus. Los primeros ensayos coincidieron con cambios manuales de discos/placa y no eran controles válidos. Una configuración fija permitió luego identificar que los drivers cargados no tenían dispositivos PCI vinculados. La ISO v24 fue retirada al construir v26, conservando su hash/manifiesto y las fuentes de modificación.

Evidencia: [reports/iteration24-pci-inport.json](../../reports/iteration24-pci-inport.json) · [reports/iteration24-pci-iso.json](../../reports/iteration24-pci-iso.json)

### v25 — Vinculaciones del bus PCI y puente ISA/EISA

Se añadieron CDD *pnp0a03→PCI y pci#cc_0601/pci#cc_0602→isapnp, clase System. En el disco fueron 4+8 valores entre dos ControlSets. El PCI raíz permitió montar el disco y llegar a Windows en Supermicro 370SLM con Mendocino y Samuel. El puente ISA resolvió nodos de teclado/InPort sin recursos: el campo de problema pasó de 12 a 0 y aparecieron recursos. El usuario confirmó teclado e InPort; posteriormente PS/2. No se cambió kernel/HAL ni bytes de drivers. v25 conserva dos revisiones históricas (PCI raíz y luego ISA); el hash final se indica en la tabla de medios.

Evidencia: [reports/iteration25-summary.json](../../reports/iteration25-summary.json) · [reports/v24-isa-binding-20261014T0410Z/diagnostico.md](../../reports/v24-isa-binding-20261014T0410Z/diagnostico.md)

### v26 — Ratón serie Microsoft verificado

La nueva instancia SERENUM Mouse mostraba *PNP0F01/SERIAL_MOUSE sin Service ni clase. Se añadieron ambas asociaciones CDD→sermouse, clase Mouse (8 valores en dos ControlSets). RAM confirmó Serial→serenum→sermouse→Mouclass; el usuario confirmó movimiento y clics tras capturar el ratón. La ISO v26 incorpora las asociaciones en HIVESYS y *PNP0F01 en TXTSETUP. Mantiene kernels/CAB/SFC de v25 y no se reinició la VM al crearla. Otros protocolos serie y bus clásicos no se declaran reparados. v26 no tiene una instalación limpia completa validada.

Evidencia: [reports/iteration26-summary.json](../../reports/iteration26-summary.json) · [reports/v24-serial-binding-20261014T0437Z/diagnostico.md](../../reports/v24-serial-binding-20261014T0437Z/diagnostico.md)


## Arquitectura y semántica del shim

El generador `build_kernel_386.py` produce código 386 residente para ambos kernels; el kernel MP puede participar en Setup, pero la admisión del shim exige un único procesador. La identidad real de familia se conserva. Para otras familias o SMP se mantiene el tratamiento nativo. El primer marco se valida y se usan las rutas nativas de excepción/retorno; no se usa CLI desde usuario.

En los binarios fuente concretos, KPCR CpuType está en FS:0x138. En el marco auditado, EIP/CS/EFLAGS están en 0x68/0x6C/0x70 y ESP de usuario en 0x74; EAX/ECX/EDX/EBX/EBP/ESI/EDI en 0x44/0x40/0x3C/0x5C/0x60/0x58/0x54. Son offsets de esta construcción y de su entrada, no un ABI universal de NT. La máscara de flags aritméticas es 0x8D5.

XADD escribe la suma en destino, retorna el valor antiguo en el registro fuente y reproduce CF/PF/AF/ZF/SF/OF. CMPXCHG compara acumulador con destino y conserva la semántica de éxito/fallo; si falla, lee el valor observado al acumulador y conserva el ciclo de escritura original sobre memoria. Esto importa para protección/COW, aunque el valor final no cambie. BSWAP usa XCHG AL,AH / ROL EAX,16 / XCHG AL,AH y restaura los flags originales. INVLPG se atiende con recarga conservadora de CR3 bajo las restricciones de paginación admitidas. CMPXCHG8B compara EDX:EAX con ocho bytes, escribe ECX:EBX o retorna el valor antiguo; solo cambia ZF y se valida el operando completo antes de cualquier escritura.

La atomicidad emulada usa exclusión de interrupciones en una CPU y RAM ordinaria. No equivale a LOCK sobre SMP, DMA/NMI arbitrarios o MMIO. Se rechazan operandos fuera de la RAM admitida, bajos/no válidos, páginas grandes, bytes distintos, identidades incorrectas y formas no soportadas. Los cruces de página no se declaran emulados: se prueban como rechazo/fallback. Las páginas ausentes o protegidas pasan a #PF nativo antes de reintentar la instrucción; no se adelanta EIP ni se completa media escritura.

Inicialmente las DLL se identificaron por base preferida y bytes; el soporte tardío TxfAux/update añade guardas PE de base/tamaño/checksum/timestamp. No hay cobertura universal de DLL reubicadas o código generado. Los drivers se resuelven por base real, nombre, checksum, tamaño y bytes, con despacho equilibrado y alternativas exactas. v19 prioriza la lista activa y usa la de arranque como respaldo; tener la instrucción en el catálogo no bastaba si la búsqueda de módulo elegía una lista obsoleta.

## Paginación, COW y CR4

La selección LFH problemática no la introdujo v11: la ISO original ya llevaba UseLowFragHeap=1. LSASRV habilitaba LFH sin comprobar CX8 y NTDLL ejecutaba CAS64 durante las asignaciones capturadas. v12 aisló esa selección; v13 conservó el opt-in pero añadió la condición de capacidad real, manteniendo heap clásico en 386/486 sin CX8. No se anuncia CX8 ficticio para activar rutas de Pentium.

En 386 no existe la protección de escritura de supervisor CR0.WP de 486. El problema de v6 fue una PTE supervisor MP con Write lógico (0x800) y Dirty (0x40), pero sin RW hardware (0x2). Se contrastaron las rutas nativas: pruebas en 0x8044C15C/0x8044C180 y marcado OR 0x42 en 0x8044F4FC. v7 admitió solo esa combinación validada, sin tocar las tablas.

v10 añadió un wrapper en la llamada del fallo de página al administrador: UP call RVA 0x67CE6 hacia MmAccessFault 0x495DE; MP call 0x6B09A hacia 0x4BFC0. Tras éxito nativo y bajo sus guardas, se privatiza una página COW de usuario mediante otra llamada nativa, preservando argumentos y propagando fallos. El contador nativo COW sin cambios en ciertas observaciones no demuestra por sí solo corrupción ni ausencia universal de actividad COW. El wrapper no implementa toda la protección WP para todos los drivers.

Los thunks CR4 de v9 actúan solo en dos lecturas de diagnóstico por kernel, guardan/restauran EFLAGS y reproducen la escritura original del valor. Para familia 3 devuelven cero; en otras familias ejecutan MOV EAX,CR4. Se conservaron las otras ocho lecturas operativas y trece escrituras por kernel. CPUID/MSR/CR4/INVD/WBINVD y extensiones opcionales no se sustituyeron indiscriminadamente: se probaron guardas de características y continuaciones SEH concretas.

## Fallos decisivos: direcciones y nivel de certeza

| Versión / version | Módulo / module | RVA | VA observada / observed | Bytes / instrucción-instruction | Certeza / confidence |
| --- | --- | --- | --- | --- | --- |
| v2 | NTKRNLMP | 0xDC69B | 0x804DC69B | LOCK XADD | Confirmado / Confirmed |
| v3 | NTDLL | 0x8006 | 0x77F88006 | F0 0F B1 51 04 · LOCK CMPXCHG [ECX+4],EDX | Confirmado / Confirmed |
| v4 | AUTOFMT | 0x961D | 0x0100961D | LOCK CMPXCHG [ECX],EDX | Contexto+binario; código no residente al capturar / Context+binary; code gone at capture |
| v5 | AUTOCHK | 0x790A | 0x0100790A | LOCK CMPXCHG [ECX],EDX | Confirmado y ejecutado en v6 / Confirmed and executed in v6 |
| v7 | KSecDD | 0xA013 | 0xFEF16013 | 0F B1 11 · CMPXCHG [ECX],EDX | Confirmado / Confirmed |
| v8 | WIN32K | 0x73D63 | 0xA0073D63 | F0 0F C1 01 · LOCK XADD [ECX],EAX | Confirmado / Confirmed |
| v8 | NTOSKRNL | 0x21668 |  | 0F 20 E0 · MOV EAX,CR4 | Fallo secundario diagnóstico / Secondary diagnostic fault |
| v9 | KERNEL32 UP | 0xB609 | 0x7C57B609 | 0F B1 11 · CMPXCHG [ECX],EDX | Sitio confirmado; vínculo inicial WINSRV parcial / Site confirmed; initial WINSRV link incomplete |
| v10/v11 | NTDLL | 0x3B232 | 0x77FBB232 | LOCK CMPXCHG8B [EBP] | Excepción LSASS confirmada / LSASS exception confirmed |
| v13 | SHLWAPI | 0x3B2DD | 0x70AAB2DD | F0 0F B1 11 · LOCK CMPXCHG [ECX],EDX | Histórico de v13 / Historical v13 |
| v14 | ESENT | 0x60F4D | 0x701D0F4D | F0 0F C1 01 · LOCK XADD [ECX],EAX | Excepción confirmada; nexo seguridad fuerte sin pila completa / Exception confirmed; security link strong, no complete stack |
| v14 | AFD | 0x125E6 | 0xFEBB35E6 | F0 0F C1 01 · LOCK XADD [ECX],EAX | BSOD confirmado / Confirmed BSOD |
| v15 | AFD | 0x1166D |  | F0 0F B1 11 · LOCK CMPXCHG [ECX],EDX | BSOD confirmado / Confirmed BSOD |
| v17 | TxfAux | 0xCB45 | 0x6DE8CB45 | F0 0F B1 11 · LOCK CMPXCHG [ECX],EDX | MSDTC/setup confirmado; svchost atribución fuerte / MSDTC/setup confirmed; svchost strong attribution |
| v17 | TxfAux | 0xC060 | 0x6DE8C060 | F0 0F B1 11 · LOCK CMPXCHG [ECX],EDX | dllhost/COM+ con Watson / dllhost/COM+ Watson context |
| v17 | update variant | 0x7FA41 | 0x0107FA41 | F0 0F B1 0A · LOCK CMPXCHG [EDX],ECX | Hash/contexto confirmado; otras variantes catalogadas / Hash+context confirmed; other variants cataloged |
| v18 | TCPIP | 0x45BAD | 0xFEE24BAD | F0 0F C1 01 · LOCK XADD [ECX],EAX | Catalogado pero no encontrado en lista antigua / Cataloged, missed by stale module list |
| v19 | Winlogon |  |  | C000021A / salida-exit 0x80 | Causa interna no recuperada; control SFC / Internal fault not recovered; SFC control |
| v21/v24 | Boot device |  |  | 7B / C0000034 / ruta ARC | Enumeración/asociación, no #UD / Enumeration/binding, not #UD |



Los códigos C000001D/C000001E y una pantalla lenta no bastan para atribuir una causa: se compararon módulo, bytes, contexto y guardas. El error DTCSETUP.CAT 0x800B0110, el resultado export/encinst=1 y errores WMI/Indeo se mantuvieron separados de las instrucciones cuya ejecución sí se identificó. En Indeo DllRegisterServer devolvió 0x8007000E; en LDAP/WMI aparecieron 0x80040154 y 0x80041013. No hubo contexto suficiente para convertirlos en una causa 486 demostrada ni se repararon simplemente ocultando sus mensajes.

## Catálogos, tiempos y logo

Los 324 de SVCPACK.INF son posiciones de un listado, no el porcentaje total de Setup ni todos los catálogos del sistema. V14 procesó también NT5INF/NT5/NT5PRTX/NT5IIS/MAPIMIG/CJIME/FP4/IMS/MQEXCHNG/PHIME/PYIME y otros. Reiniciar una copia podía reprocesar registros; los nombres históricos de CATMAST no equivalen a ejecuciones nuevas. Se compararon nuevos sufijos, tamaños y hashes de CatRoot y logs, con lectura FAT16 rb y observaciones UTC en JSONL.

En v17 se midieron 24 posiciones en 46 minutos (~115 s/posición) durante un tramo, sin extrapolarlo como ritmo fijo. La primera observación del asistente v14 fue 30,862 h después del arranque visible, pero el momento de transición solo queda acotado entre dos observaciones. El asistente v17 se observó el 12 de octubre a las 05:01 EDT. Las barras Installing Devices/Registers components/Saves settings representaban tareas diferentes; porcentajes visuales y velocidad 86Box no medían trabajo total restante.

La animación a 50 ms monopolizaba DPC; v17 la dejó a 200 ms. Sitio UP RVA 0x1D1DF, destino KeSetTimerEx 0x2B492; MP 0x1E239, destino 0x2CA46. El thunk cambia el argumento de período, conserva el retardo inicial de 50 ms y el logo blanco/barra azul. El desplazamiento y la ubicación del thunk varían entre versiones: la tabla de metadatos da los reales de cada kernel.

Se estudió RunOnce en SETUPAPI: llamada RVA 0x4424C, comprobación 0x4426B y mensaje 0xF255. Calcula (N+5)*120000 ms para el intervalo válido, con fallback de 2400000 ms (40 min). No se recuperó el argumento de la llamada histórica, por lo que no se afirmó un timeout exacto de 40 minutos en ese episodio. Tiempo del invitado y tiempo de pared pueden diferir.

Durante Saves settings, dos capturas de v17 separadas por 109,14 s de host/98,76 s de invitado atribuyeron 97,75% de CPU del invitado a setup.exe y 0,39% a System. Se observaron heap/cadenas y después WINTRUST/CRYPT32; un CALL de SFC RVA 0x9713 se resolvió al export WinVerifyTrust residente. Esto respalda trabajo de confianza/archivos protegidos en ese tramo; no una pila completa ni un bucle probado por cada firma rechazada. La velocidad de emulación fue ~90,5% del tiempo de host en ese intervalo, insuficiente por sí sola para explicar todas las horas de la fase. Evidencia: reports/v17-saves-work-20261013-b/diagnostico.md.

## Restauración de kernels, SP4.CAB y política SFC retirada

Hasta v17 se habían sustituido los CAB individuales I386/NTOSKRNL.EX_ y NTKRNLMP.EX_, pero SP4.CAB conservaba kernels originales. En el disco se encontró NTOSKRNL original SHA-256 84172dbd… y en RAM aún podía estar el parcheado: esa diferencia explica por qué una sesión continuaba y el siguiente arranque fallaba. La comparación XP corrigió una afirmación previa: XP también registró rechazos/intentonas de restauración; terminó con su kernel modificado y SP3.CAB reconstruido. No hubo prueba de una firma Microsoft reparada ni traza histórica que demostrara cada selección interna de fuente.

Desde v18 se reconstruyó SP4.CAB y se comprobaron los 158 miembros, sustituyendo solo UP/MP. Se inspeccionaron paquetes de recuperación/actualización y variantes, sin afirmar un inventario universal de instaladores externos. La lista SFC privada v18/v19 probó SHA-256, nombres, tamaños, dos callsites de WinVerifyTrust, relocaciones y errores de lectura con APIs modeladas; no probó proveedores nativos de confianza completos. La normalización del digest propio omitía solo digest embebido/checksum PE. La política se retiró en v20 tras el control de Winlogon. Por tanto la última ISO conserva SFC original y fuentes de kernel corregidas; no se afirma que resuelva todos los mensajes de firma o toda futura actualización/restauración.

## Arranque en otras placas y entrada

STOP 0x7B/C0000034 mostraba una ruta ARC no resoluble, no una instrucción ilegal. Tener INTELIDE/PCIIDE/PCIIDEX/ATAPI cargados no garantiza que existan dispositivos bajo PCI. Se eliminaron variables del auxiliar/ruta BOOT.INI en una copia autoarrancable; después se fijó una configuración para observar la asociación del bus raíz. La clase System es `{4D36E97D-E325-11CE-BFC1-08002BE10318}` y Mouse `{4D36E96F-E325-11CE-BFC1-08002BE10318}`.

| ID | Servicio / service | Clase / class | v |
| --- | --- | --- | --- |
| *pnp0a03 | PCI | System | v25 |
| pci#cc_0601 | isapnp | System | v25 |
| pci#cc_0602 | isapnp | System | v25 |
| *pnp0f02 / *pnp0f0d | inport | Mouse | v21 |
| *pnp0f01 | sermouse | Mouse | v26 |
| serial_mouse | sermouse | Mouse | v26 |
| PCI IDE IDs / PCI#CC_0101 | intelide / pciide | HDC | v21 |
| Primary_IDE_Channel / Secondary_IDE_Channel / *PNP0600 | atapi | HDC | v21 |



Las asociaciones en el disco se hicieron en ControlSet001 y ControlSet002 bajo Control/CriticalDeviceDatabase; en el medio HIVESYS usa CurrentControlSet y TXTSETUP aporta asociaciones/copia. El plan v21 de 190 valores se conserva íntegro en la evidencia, además de los 12 valores posteriores de bus y los 8 de ratón serie. La selección depende del hardware enumerado, no de la marca del procesador. INTELIDE/PCIIDE gestionan el controlador y ATAPI los canales; no son opciones mutuamente excluyentes. Un conflicto de puertos entre IDE integrado y tarjeta ISA sigue requiriendo configuración coherente.

En la prueba final, la instancia Microsoft serie pasó de carecer de Service/ClassGUID a usar sermouse y Mouclass, con problema cero. Se distinguió el cursor visible de la captura activa de 86Box; el usuario confirmó movimiento/clics. Los ratones de bus clásicos restantes siguen pendientes: el MSMOUSE.INF original comenta expresamente que no están soportados en NT5; el busmouse.sys encontrado es legado/no PnP. No se instaló a ciegas ni se declaró equivalente a InPort. Otros protocolos serie necesitan su validación propia.

## UART de 86Box: problema separado

Se capturó COM1 con LSR=0x61/Data Ready activo y FIFO de recepción vacío, IRQ4/0x3F8, divisor 96 y LCR=2. SERIAL.SYS leía ceros y repetía dentro del ISR, IRQL 23. No hubo #UD nuevo en esas muestras. En el ejecutable exacto: serial_read RVA 0x36C560, fifo_read_evt 0x4B4050, serial_timeout_timer 0x36C110, serial_write 0x36CBA0. El callback puede poner Data Ready con FIFO vacío; no se capturó el primer evento del episodio histórico.

Se preparó `uart-coherence-fix-v1/86box-v5.2-uart-coherence.patch`: coherencia de Data Ready, cancelación de timeouts, lectura y ocupación del búfer circular. Funciones C originales/corregidas pasaron 29765 comprobaciones ASAN/UBSAN; temporizadores y PIC eran dobles de prueba. El emulador completo no se compiló ni reemplazó. En la prueba Microsoft serie posterior el UART era coherente (LSR=0x60, identificación 0x4D) y la corrección PnP permitió movimiento. Esto no invalida el fallo histórico ni acredita su eliminación.

## Construcción, aplicación y reproducción

El flujo real fue: capturar el fallo y sus bytes; fijar identidad/hash de fuentes; validar candidatos con flujo/relocaciones; ampliar selección y guardas del constructor; generar kernels; ejecutar suites vinculadas a sus hashes; empaquetar CAB; comprobar extracción ISO9660/Joliet, El Torito y contenido; cerrar la instancia autorizada antes de copiar; verificar la copia completa; sustituir solo archivos/rangos previstos; arrancar; comprobar shim residente y progreso/logs. Las reparaciones sobre una copia preservaron catálogos y progreso, pero no sustituyen una prueba limpia desde disco vacío.

Scripts orientativos por etapa: build_iteration1_iso.py; build_iteration2_iso.py; build_kernel_386.py/build_iteration3_iso.py; build_conditional_lfh_v13.py/build_conditional_lfh_iso_v13.py; prepare_catalog_v15.py/prepare_catalog_v16.py; prepare_boot_animation_v17.py; prepare_user_catalog_v18.py/rebuild_sp4_cab.py/build_sfc_policy_v18.py; prepare_resumed_v18.py/prepare_resumed_v19.py; build_v20_sfc_control_iso.py; build_v21_input_storage.py; prepare_v22_portable_boot.py/prepare_v23_self_boot.py; prepare_v24_pci_inport.py/build_v24_pci_iso.py; stage_v24_bus_binding.py/stage_v24_isa_binding.py/build_v25_bus_iso.py; stage_v24_serial_binding.py/build_v26_serial_iso.py.

No ejecutar todos esos scripts de forma consecutiva sobre el trabajo actual. Varios rechazan salidas existentes; otros capturan procesos o hacen cambios offline, y algunos contienen etiquetas/direcciones históricas. La raíz de scripts evolucionó; los snapshots de código y hashes de cada versión tienen prioridad para reproducirla. Las dependencias locales incluyen Python, pefile, Capstone, Keystone, Unicorn, pycdlib, makecab/expand y, en la edición de hives citada, libhivex/WSL. No se vuelven a ejecutar aquí pruebas costosas ni scripts de modificación solo para documentarlos.

Las pruebas incluyen referencia diferencial de registros/flags/memoria, éxito/fallo, acceso inválido, guardas CPU/SMP/identidad/bytes, bases y relocaciones, #UD real/IRETD con marco suministrado, COW, CR4, animación y matriz por driver. Unicorn no ofrece un modelo 386 adecuado para inducir todas las excepciones como hardware: algunas capacidades AC/ID y marcos se modelaron explícitamente. Las cifras de distintas versiones se solapan y no deben sumarse como pruebas independientes del producto final.

## Metadatos exactos y matriz final

### Hooks y tamaños por kernel

| v | Kernel | SHA-256 salida / output | Hook #UD RVA | Shim RVA | Bytes shim | Stats RVA | Sitios / sites |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 3 | ntkrnlmp.exe | 552c61a77e829be69294d28942a00db30a7eae9a52152c7eb9840da906999726 | 0x69d09 | 0x194280 | 113715 | 0x1c4280 | 390 |
| 3 | ntoskrnl.exe | a98bf8baaf41e00eeab3c6743ad2613b56e61ba968b21bfdf000dd65ecc649de | 0x6695a | 0x18ec00 | 154214 | 0x1bec00 | 542 |
| 4 | ntkrnlmp.exe | 8e6647fce194d7e46230718c431326b6887c3d1007bd87aef7ee379841a43073 | 0x69d09 | 0x194280 | 188308 | 0x1f4280 | 625 |
| 4 | ntoskrnl.exe | 81f65e64057c41473789b55e587c661ec7b550784c9353664669f4b56ea39849 | 0x6695a | 0x18ec00 | 228803 | 0x1eec00 | 777 |
| 5 | ntkrnlmp.exe | 3ff9073c731f601feff507ab09fa8601ea222e61cda50e9390773935869c41d6 | 0x69d09 | 0x194280 | 197703 | 0x1f4280 | 650 |
| 5 | ntoskrnl.exe | 109e896a1d6903aae6d03c3af85200e1764d16cd841e7951739d13296255feac | 0x6695a | 0x18ec00 | 238198 | 0x1eec00 | 802 |
| 6 | ntkrnlmp.exe | 40e1908b64db2c834e740c651469be3fd835022c8276389f3012908017b5e8cb | 0x69d09 | 0x194280 | 211260 | 0x1f4280 | 675 |
| 6 | ntoskrnl.exe | 875da99003b7c3197177c44d3a4db86d83cdc0d4ee341c165260718c9499e0a7 | 0x6695a | 0x18ec00 | 253031 | 0x1eec00 | 827 |
| 7 | ntkrnlmp.exe | 6fe453341be6a28e5baaee1311accb753570265845b7325515cb6563f0c2754e | 0x69d09 | 0x194280 | 229484 | 0x1f4280 | 675 |
| 7 | ntoskrnl.exe | 875da99003b7c3197177c44d3a4db86d83cdc0d4ee341c165260718c9499e0a7 | 0x6695a | 0x18ec00 | 253031 | 0x1eec00 | 827 |
| 8 | ntkrnlmp.exe | b843faca53834c05d05dadba3f85b73f16098780fbf4d9811d08fb043469a650 | 0x69d09 | 0x194280 | 230277 | 0x1f4280 | 677 |
| 8 | ntoskrnl.exe | f3df62710a2c25607bfa18090655a0e5c5085320e37391db11e370cc378aee92 | 0x6695a | 0x18ec00 | 253768 | 0x1eec00 | 829 |
| 9 | ntkrnlmp.exe | 1f653d17f99102f141f580a6b003cb9fac51b75845d9f619c9bf0b824a23fe79 | 0x69d09 | 0x194280 | 245217 | 0x1f4280 | 725 |
| 9 | ntoskrnl.exe | 74819d7b6c0350a29fed37717987c31f9cdef8810d4168a580223460264cc1b5 | 0x6695a | 0x18ec00 | 267441 | 0x1eec00 | 877 |
| 10 | ntkrnlmp.exe | 918e6a3c372c4c99d59b6b572f662ebd1efc32112fc295f8d378267167c195e9 | 0x69d09 | 0x194280 | 247518 | 0x1f4280 | 730 |
| 10 | ntoskrnl.exe | bdb301ef89d50036aad1e544a555138756d55155b07891790011cb4ecc3b1515 | 0x6695a | 0x18ec00 | 269614 | 0x1eec00 | 882 |
| 11 | ntkrnlmp.exe | 0ef8f28c6ffb56406d0ba4ccbea201e33550559fe0d3131358961e9c827b25a7 | 0x69d09 | 0x194280 | 248830 | 0x1f4280 | 733 |
| 11 | ntoskrnl.exe | 85b14445bb9bfa4ddb11749caa4ce3a8f2c22b83756d125d4d07e75e39bf767f | 0x6695a | 0x18ec00 | 270830 | 0x1eec00 | 885 |
| 14 | ntkrnlmp.exe | af191dbdf4c6926b90a072391b7f4cc3a4e25b29dd099ed8afdffa225e1644d5 | 0x69d09 | 0x194280 | 639342 | 0x269280 | 1697 |
| 14 | ntoskrnl.exe | 97900aa936c64d1ab9330878973b63844f6a8134ab351a75b1ec98f83b8124c6 | 0x6695a | 0x18ec00 | 635534 | 0x276c00 | 1849 |
| 15 | ntkrnlmp.exe | f924d3da8d5c0ed78eb96298961a373741a52aba16201a438cdacd1bcf48440a | 0x69d09 | 0x194280 | 1236062 | 0x364280 | 3711 |
| 15 | ntoskrnl.exe | 782776d35ce29b015bc9ee9c8c649fbb9f4c5a9b2f2eb71aeb0023032835c3c2 | 0x6695a | 0x18ec00 | 1184398 | 0x371c00 | 3863 |
| 16 | ntkrnlmp.exe | e697a078f2b8b90f9f01612885efddf6cbb27a80b83f6f7b4a0e39dde006bd1f | 0x69d09 | 0x194280 | 1294702 | 0x37c280 | 3899 |
| 16 | ntoskrnl.exe | a2f5d5d66d7d6c09a592fbaddc61a526499dbaa817c79605b3f7a8eb66394b17 | 0x6695a | 0x18ec00 | 1238206 | 0x389c00 | 4051 |
| 17 | ntkrnlmp.exe | b511dbacff5f29d2e465222517d6491343b745af7fd4251cc3c6fbd752371479 | 0x69d09 | 0x194280 | 1294702 | 0x37c280 | 3899 |
| 17 | ntoskrnl.exe | ad2416f1614d351e068e35334fe64288326cf02cb4e794ee293fd194b8d09f14 | 0x6695a | 0x18ec00 | 1238206 | 0x389c00 | 4051 |
| 18 | ntkrnlmp.exe | 8f689b5f3bca18ce2e4cb4d07d727a8c20fe82a5160a7e92633185c26c82e788 | 0x69d09 | 0x194280 | 1398430 | 0x391280 | 4071 |
| 18 | ntoskrnl.exe | 9b7c75b093e83391610b4a1743659d7ca9d8da6eed746fcebf6af015ec92614e | 0x6695a | 0x18ec00 | 1337102 | 0x39ec00 | 4223 |
| 19 | ntkrnlmp.exe | 251b15a25e13dbe31aff27fce1a7ba2db4422d48415b6e9d8d18a1a836301fd6 | 0x69d09 | 0x194280 | 1398494 | 0x391280 | 4071 |
| 19 | ntoskrnl.exe | b4be2f47568ae153e26ccdea08fe2c12996757f3c9ed1879394894f4b3c13a9d | 0x6695a | 0x18ec00 | 1337166 | 0x39ec00 | 4223 |


v12/v13 heredan kernel v11; v20–v26 heredan kernel v19. La siguiente tabla desglosa los controles del kernel v19, aún vigente en v26.

| Kernel | Control | RVA | Bytes / detalle-detail |
| --- | --- | --- | --- |
| ntkrnlmp.exe | gate | 0x15742e |  |
| ntkrnlmp.exe | hook | 0x69d09 | f6456c017457 |
| ntkrnlmp.exe | fallback | 0x69d66 |  |
| ntkrnlmp.exe | fallthrough | 0x69d0f |  |
| ntkrnlmp.exe | ret | 0x68a70 |  |
| ntkrnlmp.exe | pf | 0x6b05c |  |
| ntkrnlmp.exe | cow_wrapper_rva | 0x2e98a0 |  |
| ntkrnlmp.exe | cow_native_mm_rva | 0x4bfc0 |  |
| ntkrnlmp.exe | cow_pf_call_rva | 0x6b09a | e8210ffeff |
| ntkrnlmp.exe | relocation_rva | 0x391380 |  |
| ntkrnlmp.exe | CR4 dump_header_pae_query | 0x2289e | 0f20e08945fc → thunk 0x2e9850 9c64803d38010000037507b800000000eb030f20e09d8945fce93690d3ff |
| ntkrnlmp.exe | CR4 save_processor_control_state | 0x32a07 | 0f20e08982d8020000 → thunk 0x2e9870 9c64803d38010000037507b800000000eb030f20e09d8982d8020000e97f91d4ff |
| ntkrnlmp.exe | Animation CALL | 0x1e239 | e808e80000 → e832b72c00; thunk 0x2e9970 c7442410c8000000e9c930d4ff |
| ntoskrnl.exe | gate | 0x1523a1 |  |
| ntoskrnl.exe | hook | 0x6695a | f6456c017453 |
| ntoskrnl.exe | fallback | 0x669b3 |  |
| ntoskrnl.exe | fallthrough | 0x66960 |  |
| ntoskrnl.exe | ret | 0x656dc |  |
| ntoskrnl.exe | pf | 0x67ca8 |  |
| ntoskrnl.exe | cow_wrapper_rva | 0x2d5290 |  |
| ntoskrnl.exe | cow_native_mm_rva | 0x495de |  |
| ntoskrnl.exe | cow_pf_call_rva | 0x67ce6 | e8f318feff |
| ntoskrnl.exe | relocation_rva | 0x39ed00 |  |
| ntoskrnl.exe | CR4 dump_header_pae_query | 0x21668 | 0f20e08945fc → thunk 0x2d5240 9c64803d38010000037507b800000000eb030f20e09d8945fce910c4d4ff |
| ntoskrnl.exe | CR4 save_processor_control_state | 0x30b8f | 0f20e08982d8020000 → thunk 0x2d5260 9c64803d38010000037507b800000000eb030f20e09d8982d8020000e917b9d5ff |
| ntoskrnl.exe | Animation CALL | 0x1d1df | e8aee20000 → e87c812b00; thunk 0x2d5360 c7442410c8000000e92561d5ff |

### Modificaciones directas relevantes

| v | Módulo / module | Tipo / type | RVA | Offset archivo / file | Antes / before | Después / after |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | SETUPLDR.BIN | cpu_gate |  | 0x1f2c6 | 740b | eb0b |
| 2 | ntkrnlmp.exe | cpu_gate | 0x15742e | 0x15742e | 750f | eb0f |
| 13 | lsasrv.dll | cx8_lfh_hook | 0x359c3 | 0x34fc3 | 830d282e5b7820 | e9988b03009090 |
| 13 | lsasrv.dll | cx8_lfh_thunk | 0x6e560 | 0x6db60 | 000000000000000000000000000000000000000000000000000000000000000000000000000000 | 9c803d7602fe7f0074179d50e800000000588d80b748000083082058e94974fcff9de94374fcff |
| 18 | sfc.dll | withdrawn_private_trust_call | 0x9713 | 0x8d13 | ff15000f9976 | e8e818010090 |
| 18 | sfc.dll | withdrawn_private_trust_call | 0x9783 | 0x8d83 | ff15000f9976 | e87818010090 |
| 19 | ntkrnlmp.exe | animation_call | 0x1e239 | 0x1e239 | e808e80000 | e832b72c00 |
| 19 | ntkrnlmp.exe | cpu_gate | 0x15742e | 0x15742e | 750f | eb0f |
| 19 | ntkrnlmp.exe | diagnostic_cr4 | 0x2289e | 0x2289e | 0f20e08945fc | e9ad6f2c0090 |
| 19 | ntkrnlmp.exe | diagnostic_cr4 | 0x32a07 | 0x32a07 | 0f20e08982d8020000 | e9646e2b0090909090 |
| 19 | ntkrnlmp.exe | native_cow_call | 0x6b09a | 0x6b09a | e8210ffeff | e801e82700 |
| 19 | ntkrnlmp.exe | ud_hook | 0x69d09 | 0x69d09 | f6456c017457 | e972a5120090 |
| 19 | ntoskrnl.exe | animation_call | 0x1d1df | 0x1d1df | e8aee20000 | e87c812b00 |
| 19 | ntoskrnl.exe | cpu_gate | 0x1523a1 | 0x1523a1 | 750f | eb0f |
| 19 | ntoskrnl.exe | diagnostic_cr4 | 0x21668 | 0x21668 | 0f20e08945fc | e9d33b2b0090 |
| 19 | ntoskrnl.exe | diagnostic_cr4 | 0x30b8f | 0x30b8f | 0f20e08982d8020000 | e9cc462a0090909090 |
| 19 | ntoskrnl.exe | native_cow_call | 0x67ce6 | 0x67ce6 | e8f318feff | e8a5d52600 |
| 19 | ntoskrnl.exe | ud_hook | 0x6695a | 0x6695a | f6456c017453 | e9a182120090 |
| 19 | sfc.dll | withdrawn_private_trust_call | 0x9713 | 0x8d13 | ff15000f9976 | e8e818010090 |
| 19 | sfc.dll | withdrawn_private_trust_call | 0x9783 | 0x8d83 | ff15000f9976 | e87818010090 |

Las llamadas de SFC RVA 0x9713/0x9783 y la política añadida solo corresponden al ensayo v18/v19: se retiraron en v20. LSASRV mantiene longitud 513808 y SHA-256 3ed3daa112dc19515c65d978bdc73b07340662a1dd0564ec8de9916006da10e6. Los cambios PE del kernel convierten/amplían la sección previa a .reloc en .386fix residente, desplazan .reloc, conservan sus bytes y actualizan tamaños/directorio/checksum. El constructor comprueba que el código generado no contenga los opcodes incompatibles que emula.



### Módulos admitidos por el kernel v19 heredado por v26

Son 70 identidades, contando UP/MP y variantes por hash; no 70 archivos modificados directamente. Los RVA individuales están en el catálogo común.

| Módulo / module | Dominio / domain | SHA-256 fuente / source | Sitios / sites | Operaciones / operations |
| --- | --- | --- | --- | --- |
| 1394bus.sys | driver | 49be92cb77bef5a0db44e76d94b968ae63c6269f21a0aa43a5dc1b461bba5720 | 134 | bswap:134 |
| a1base.sys | driver | 218252d8081a8a265d791a6b38f023ac68a513fadf6a46987f4b89f8e4c4cc03 | 2 | xadd:2 |
| acpi.sys | driver | ab3e720cc7dc1f15bc01dbb42d751f21b6e1562cf8262e6b64dece62f7336c58 | 4 | cmpxchg:4 |
| afd.sys | driver | 5c43ba799e6e07d46a195241bdd27d0b35290b0d493047632fa3207e9b566560 | 276 | cmpxchg:27, xadd:249 |
| b1cbase.sys | driver | fac19fc18500a50cb4e8809f1f1946f50d031504acc887cca4ae8479c3820372 | 2 | xadd:2 |
| banshee.dll | driver | f7a3da67f6fc22fb6c407a4a36af2dcefafbd98d5b4346f4223b8d195f6d2610 | 4 | bswap:4 |
| dxapi.sys | driver | 943e53683ce11630f3dd4954208c1f1e16c2b59efd4f4f4b977c794a4aa1abb7 | 1 | xadd:1 |
| fbase.sys | driver | 2c2a16c9012dbf5f697863b8a3021d853d3ceb10ad28a93e37fa735a7cf47a4d | 2 | xadd:2 |
| fips.sys | driver | 90528f7f8315d46ed554592531a05f54d6cf44f4e1b7838d9a2e62d40f0fa6e4 | 3 | cmpxchg:2, xadd:1 |
| fpcibase.sys | driver | 9127a06f0256e608f35f3989cfda7fa555f6837cf6d5e57a2d28add4f98bbeff | 2 | xadd:2 |
| fpcmbase.sys | driver | 53d73c0b0dd6968481e9216ec303f3a397489e4c408ba2f2dbdcd00e95a85a71 | 2 | xadd:2 |
| fpnpbase.sys | driver | bf1ebd31214755345329770185f99a73f971d5bd5bb618ac05aa667cdcbb0e60 | 2 | xadd:2 |
| fusbbase.sys | driver | 288d0a926a2cc1d98901c29bd27d57370dc4a678544837dbf48310371bc5d66e | 2 | xadd:2 |
| fxusbase.sys | driver | 75aa18685056cf44d1e608a37ec200a886d3408e5a330f9f66d90b7071fa9315 | 2 | xadd:2 |
| ipfltdrv.sys | driver | f5e1c78f96a7c1e94a2a6927b28a3be3cc047a5e791345f395c887831a534503 | 74 | xadd:74 |
| ipsec.sys | driver | f620cd500dda650d7fb945b205aa9d68cd42038b07eb064d9ed1c557df88a98a | 153 | xadd:151, cmpxchg:2 |
| ksecdd.sys | driver | 4038e2e1a1a52edd0c2fcfc72ffaaf2639ed4468bd63ea4c797dbd2ce3d46772 | 2 | cmpxchg:1, xadd:1 |
| lvcodek.sys | driver | cdb704a9096ddab76ae12207f36cb5f66eb5678c8384f2613185cefb9dba5cc6 | 18 | bswap:18 |
| msdv.sys | driver | 0c7fb8c17f5ea058cd65ce8f5e6fe47b76b99fad4a59667974c2989c99468078 | 7 | bswap:7 |
| msircomm.sys | driver | db6653d618b90b52388d6513f1f56ce5827079b528f371f9a4d83ae755a4e14b | 2 | xadd:2 |
| netbt.sys | driver | b2ea2c3586427b7d575cc2877812c617632fd529994814827598b023d5d8830d | 98 | xadd:98 |
| ntfs.sys | driver | 1b9d38390fb3111eeebdf9f9a496a202525f118b4e77abfe9f4420a607c5ba60 | 105 | xadd:103, cmpxchg:2 |
| ntfs40.sys | driver | 6e1c4c10c3df3712cfed9a531395e8d570f1631d42144d0e16788d9baf8d37a2 | 62 | xadd:62 |
| nwlnkflt.sys | driver | f0f67ef092e4f09f409a5bdc54ec70ff1ef750d18531c7928465d7b35c9a7310 | 5 | xadd:5 |
| nwlnkfwd.sys | driver | 6431a2a1e62bff5b94d78b191225cc8c8265d61fb081e611a3aaf3423c3508d0 | 249 | xadd:244, cmpxchg:5 |
| nwlnkipx.sys | driver | 25760421ad97b628d5550f86e0bb88006689c48cfe43d051cbb993bebea140d3 | 358 | xadd:358 |
| nwlnknb.sys | driver | 206f7cb7911f1e118741e20c1a768a579a03ba04b73d6b57ff2c103ac6e35e8d | 65 | xadd:65 |
| nwlnkspx.sys | driver | a5add971dc05bcc0db81d397ecf3bd225f009f54d93f9d602c821372c0693f4f | 68 | xadd:68 |
| nwsap.sys | driver | b3b322f90674b3e6684db87b821eba7224bf63849cccf3d934e29ff39a40f5b8 | 5 | xadd:5 |
| nwsipx32.sys | driver | ef2c61d115da0eeb472b76ed2437c124dd0451a71220081e975a2024bbcf2a66 | 38 | cmpxchg:38 |
| ohci1394.sys | driver | 2706bc430dd38042db0ae8c4a30de96802f627047f527c48d6b460430b86b507 | 24 | bswap:24 |
| pca200e.sys | driver | dd043ea312677de335a6fd84d93607a077a6b700caed03a438d2d40e8fe1839a | 11 | bswap:11 |
| perm2dll.dll | driver | fa6d595c2caa48fb972872df9e06780e1b1bb9082f1ec178f9758642062106ea | 9 | bswap:9 |
| psched.sys | driver | c204cd6953da16fc999c46ee2a195b564de9e36ebec15ce064e0d58db5bb1cc3 | 89 | xadd:89 |
| sbp2port.sys | driver | 23eb29817a56adaf29461af9f707f22de25cf138cc0fd0f53bcd39b43ff3a85d | 85 | bswap:85 |
| sonydcam.sys | driver | 1bcf1ff11688570103152d33185c55bdcdbc9084124cf4f10b66033d025479af | 9 | bswap:9 |
| spud.sys | driver | 06525155107d75f41c1e2477453cda56645b139cbc75559a74b55cc7c58a8efe | 14 | cmpxchg:2, xadd:12 |
| srv.sys | driver | 52ce28bde2dbef839ece0f894f1e7927c53a993697c8c265f9d359441f9c7359 | 3 | cmpxchg:2, xadd:1 |
| tcpip.sys | driver | 80af01f8079a33934d674ca71fd4b90256119cf720a476996b31d055253a74fc | 262 | xadd:245, bswap:15, cmpxchg:1, cmpxchg8b:1 |
| vga.dll | driver | 900d42f45391225b227cdfc4337b180542b46d0856d65ac11bee6526b89faee6 | 13 | bswap:13 |
| videoprt.sys | driver | 40cd79d6c94bdffdcc6e384255b2eb4e7d3860a5dea95ca2368fd4e41db1fa5b | 5 | xadd:5 |
| voodoo3.dll | driver | df62058d6470b91596140ac531fd1cfd28e2309158579715b2fb1787ff164e65 | 4 | bswap:4 |
| win32k.sys | driver | 414cc2568ba7f11fa58490060c947477f44d6218e6c52e01deea1bbe8a364a92 | 48 | xadd:43, bswap:3, cmpxchg:2 |
| ntkrnlmp.exe | kernel | 0475b4d13494a377af1cbcc6b3a9f20074460424a97c260766b1c8e1effc2c81 | 390 | xadd:356, cmpxchg:27, invlpg:4, bswap:3 |
| ntoskrnl.exe | kernel | 84172dbd7e148dcf6e87c2e75e0c8716b3afcb6041b39802f63fd7fb67d7a152 | 542 | xadd:369, cmpxchg:126, invlpg:44, bswap:3 |
| amstream.dll | user | b7038cd1cb7f17de9e8a978f1b4014fb8d60ff4260fda4b8fbafa1bde816827e | 1 | bswap:1 |
| autochk.exe | user | 9c20742e1a5818023180175134b2efa27f968d2b995d3519907b2f3c2aa739df | 25 | cmpxchg:10, xadd:15 |
| autoconv.exe | user | e78375e6c40ee2911b70cfb8f4f337ce4b36ac303b63679a19c1e9fd0b18f737 | 25 | cmpxchg:10, xadd:15 |
| autofmt.exe | user | 1f090cc904215030e76142e1b39918d2fbc60604acb9b0f0b242b8ece8888f29 | 25 | cmpxchg:10, xadd:15 |
| cdosys.dll | user | d4d49052b4693ab9f251c61500b0c2753eb4b9b96d224709a5618fddc7c890ec | 1 | bswap:1 |
| csrsrv.dll | user | 5d44ce825884db2caac5a2c122c41d459abd982b366ade58c90df52d2c78083d | 11 | xadd:11 |
| dxtmsft3.dll | user | 1b73b28a2c190adcfefce9b5cbc40eec8f9a3a97575459fc1806c5d360da453f | 2 | bswap:2 |
| esent.dll | user | c7394e9a1c7d1edabf4992c2efa596a1cd142048e8608dae2c401f33d76a6f38 | 797 | cmpxchg:665, xadd:132 |
| imm32.dll | user | 6f13b5022e20705417ab5d5c0890ef19d68cdc467c5238158ff3f637213e1200 | 5 | xadd:5 |
| kernel32.dll | user | 52a28a95bf1db9a9cd5638dac050d59dd47ab22d305b7b3d9e742a1f6a227975 | 5 | xadd:3, cmpxchg:2 |
| kernel32.dll | user | 6b05b0749b5dd86da94cc4acd062ca05472509f70216b56cd4a5b9809c602e73 | 5 | xadd:3, cmpxchg:2 |
| msdart32.dll | user | 309e19b7165cca0803211f4c1f546a789fb844199ae07f0493bb05bb2d99cebc | 2 | cmpxchg:2 |
| msxml.dll | user | 4df536f5d50527a1c58175b3c7337d1103381f2d8b2b6a367b3fb0ec7b4ef687 | 2 | cmpxchg:1, xadd:1 |
| ntdll.dll | user | ed276d6a3ae93c71a6cef73672b82e3808211da1c63bf7d3e23d93294e54813a | 99 | cmpxchg:11, xadd:82, bswap:3, cmpxchg8b:3 |
| odbc32.dll | user | fa533bc8bd75f486d7a5a0fb2b1c7e00404b2cb2e482d97b2b52ffb661b69d99 | 14 | cmpxchg:14 |
| qdv.dll | user | fb617fe26787e47b415811053c53b4c6ae0bec80873cf7811339acde77191ca0 | 20 | bswap:20 |
| qdvd.dll | user | 0d2b0650dcb4c0c0c70d359fb9e367ebce996e2eacf033b41563f5b398b3fcf9 | 2 | bswap:2 |
| quartz.dll | user | 07b4c1c3fd39fa5ca86e443db9ddcb22c1ec36d4da28d06df78ca64fb5917222 | 8 | bswap:8 |
| shlwapi.dll | user | 33cadda2019384cfdf94e2fd0342b88105cdcb63f7a6e588860c8d89629d7d46 | 1 | cmpxchg:1 |
| txfaux.dll | user | 2d17a1984c2ee23d52ffeb2a405d7eb65984230befa09562d0d2324dc48ecee4 | 159 | cmpxchg:25, xadd:134 |
| update.exe | user | 1093c3ae9be9197fd49c0773888ecbe6e6985eada9df01af46c52a9c305a50b2 | 2 | cmpxchg:2 |
| update.exe | user | 480bbbbd89d8275bacdd5cfce22d845785de61a1fbee787ebd2f67c54eaf3e21 | 6 | cmpxchg:6 |
| update.exe | user | fadc30d8a636762c424ff4f49d528f22d59c46c20c24c5c4b73badb4deb5e8a1 | 5 | cmpxchg:5 |
| user32.dll | user | 291210cf381dc269f8847a86e59a7cf775e5dd4086f94ff1266714f34ff55063 | 8 | cmpxchg:6, xadd:2 |
| winhttp.dll | user | a4317d61d62a9564836aeb25887cc727468e26c174d64da54ed54e3ab9f11b84 | 128 | bswap:1, xadd:104, cmpxchg:23 |



### Identidad de los medios y variantes

| v | Tipo / type | Bytes | SHA-256 ISO | Informe / report |
| --- | --- | --- | --- | --- |
| 1 | ISO | 594280448 | 06eb84c9bb525a2bfad3382c40c23111c48d4926f20fa88fb607ce1275d4ad0f | [reports\iteration1-iso.json](../../reports/iteration1-iso.json) |
| 2 | ISO | 594280448 | c04ce5d8011e2d7d5a92c4e63a4cf01548a7c240554e9a941f767340bbbba447 | [reports\iteration2-iso.json](../../reports/iteration2-iso.json) |
| 3 | ISO | 595812352 | 1645bc99388fb5169d77a8d65e7c5a2cf619d0b997c6feee3c2e962d396a23fe | [reports\iteration3-iso.json](../../reports/iteration3-iso.json) |
| 4 | ISO | 595836928 | d4d97b7e88724975b0688101434231099735457d994b5cd475479cd01a15a1d7 | [reports\iteration4-iso.json](../../reports/iteration4-iso.json) |
| 5 | ISO | 595843072 | 5a71278112e60342b68405360f205179c2bfa1b64fd62720fdc6cedf5e71c81a | [reports\iteration5-iso.json](../../reports/iteration5-iso.json) |
| 6 | ISO | 595849216 | b4105bb0049f6b0e4f59a29f7302a7a974ce002bbb8fdf518e3513adc08b00a3 | [reports\iteration6-iso.json](../../reports/iteration6-iso.json) |
| 7 | ISO | 595853312 | ecd8b2b9ecff0cb5f3a595ab5593eb55ee7e40731e77504ab1b577ac18c9bdcc | [reports\iteration7-iso.json](../../reports/iteration7-iso.json) |
| 8 | ISO | 595853312 | 1b20433942215f7d83ed4aa901dff69186e791a7bc6bac91b16694e5af05588f | [reports\iteration8-iso.json](../../reports/iteration8-iso.json) |
| 9 | ISO | 595855360 | 6b2f992fa7ea5f6e267c1ec204996c7bdf22038c514522362b840d697d08bd70 | [reports\iteration9-iso.json](../../reports/iteration9-iso.json) |
| 10 | ISO | 595861504 | 6350c620a905ccf3276e895f9fe50303b04eed559b2db70f12d1d3b32cdf6741 | [reports\iteration10-iso.json](../../reports/iteration10-iso.json) |
| 11 | ISO | 595855360 | 8027edb04aa8e9344fad53d34f4089223980c562f7f7920bda14ae5766971a29 | [reports\iteration11-iso.json](../../reports/iteration11-iso.json) |
| 12 | ISO |  | 3c1803dec499af127d1024f3a43f60edd91f0539694b1d4a14fc3a71ba5838cf | [reports\iteration12-lfh-off.json](../../reports/iteration12-lfh-off.json) |
| 13 | ISO | 595855360 | fde5a026194559ebffb8839721b1b8f0364bc35408a94b6fafa0112cf8519947 | [reports\iteration13-iso.json](../../reports/iteration13-iso.json) |
| 14 | ISO | 597547008 | 4b8021a600eceadbcd6d16141c0a54d72a75e243f32e69b406615ae9e7544a57 | [reports\iteration14-iso.json](../../reports/iteration14-iso.json) |
| 15 | ISO | 599410688 | caf8b98527da1db5b46e1079a41b9f2d9e9965d0cc3db94cf518080bb931a3f2 | [reports\iteration15-iso.json](../../reports/iteration15-iso.json) |
| 16 | ISO | 601284608 | c47fa0dd49689064ebd959e876660b4cd446c46640182e8ca3ff15f78a29882c | [reports\iteration16-iso.json](../../reports/iteration16-iso.json) |
| 17 | ISO | 603162624 | 2d74057d489acb51ce9a49b19f7345b8f33b103d9b27f4320da5d7f8c42f03cb | [reports\iteration17-iso.json](../../reports/iteration17-iso.json) |
| 18 | ISO | 612311040 | a146f0530d8125bf4731af684a6e9bb21d625369668e46a2cd814a5ab28468e7 | [reports\iteration18-iso.json](../../reports/iteration18-iso.json) |
| 19 | ISO | 612304896 | 824b5d7e8bf19baa68c3eb4f18433bcef285470e414ea49fb21ac3d838e87420 | [reports\iteration19-iso.json](../../reports/iteration19-iso.json) |
| 20 | ISO | 612343808 | 4d6944248d0c8e9b7951f4768fc33dfc105f70d74ad3a86a3861ec19deac4513 | [reports\iteration20-iso.json](../../reports/iteration20-iso.json) |
| 21 | ISO | 612364288 | 3d5fb3cb22f47a64903c15764baa4680c65ae592d6af59b6ff835ed954727362 | [reports\iteration21-summary.json](../../reports/iteration21-summary.json) |
| 22 | disk/VM variant, ISO21 reused |  | 3d5fb3cb22f47a64903c15764baa4680c65ae592d6af59b6ff835ed954727362 | [reports\iteration22-portable-boot.json](../../reports/iteration22-portable-boot.json) |
| 23 | disk/VM variant, ISO21 reused |  | 3d5fb3cb22f47a64903c15764baa4680c65ae592d6af59b6ff835ed954727362 | [reports\iteration23-self-boot.json](../../reports/iteration23-self-boot.json) |
| 24 | ISO |  | cf9bbe36670fbbd832cebf138d5e33183fe881d8d1e4527bf8fbba34d568b101 | [reports\iteration24-pci-iso.json](../../reports/iteration24-pci-iso.json) |
| 25 | ISO |  | b80031d883c9fdd77b12b02ccd47bdb39adcee7e5fb7dc60e46d8b202f6f22bb | [reports\iteration25-summary.json](../../reports/iteration25-summary.json) |
| 26 | ISO | 612364288 | 87e841028cc58c2f98ea6458f18edc0d28c363998102dfa5b6916a42daa4d460 | [reports\iteration26-summary.json](../../reports/iteration26-summary.json) |

Los hashes son los registrados en los manifiestos históricos. No se reconstruyó ni se releyó cada ISO antigua; algunas ya se retiraron. v26 mide 612364288 bytes frente a 594280448 de la fuente: la diferencia final no debe atribuirse solo al número de instrucciones; incluye secciones/reservas, CAB, fuentes de recuperación y metadatos.


## Pendientes y criterios que siguen abiertos

Falta completar y documentar una instalación limpia repetible desde v26 en disco vacío, con verificación de kernel instalado/residente y fuentes de recuperación después de Setup/SFC/RunOnce, reinicio en frío, COM+/MSDTC/WMI/actualizaciones y aplicaciones básicas. Falta una matriz de placas/controladores suficientemente amplia para afirmar «todas las placas». El escritorio mostrado no garantiza que cada componente dañado en un intento previo haya quedado reparado.

Siguen fuera de una garantía general SMP, operandos MMIO/cruce de página, binarios arbitrarios reubicados, código generado, variantes no catalogadas y hardware físico. Los 13 contextos conservados y demás candidatos excluidos deben consultarse antes de ampliar cobertura. La política SFC retirada no se presenta como solución vigente. El parche UART necesita compilación/ensayo completo si se decide incorporarlo. Bus clásicos y otros protocolos serie siguen pendientes.

Esta documentación preserva errores, correcciones y resultados contradictorios cuando existieron. Un futuro parche debe partir del binario/hash correcto y de evidencia nueva, no de la promesa de que nunca habrá otra BSOD.
