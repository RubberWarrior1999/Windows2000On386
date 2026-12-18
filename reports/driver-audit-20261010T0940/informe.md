# Auditoría de instrucciones posteriores al 386 en controladores

Se leyó el disco v14 con FAT16 en modo rb y el CD sin montar ni modificar. Se incluyeron los controladores instalados, otros PE nativos (HAL, vídeo, teclados), DRIVER.CAB/SP4.CAB y variantes directas/UNIPROC del CD. Los kernels se excluyeron porque su shim ya se analiza por separado. No se modificó la VM ni se generó una ISO nueva.

Se analizaron **790 imágenes únicas**, incluidas **189 instaladas** (130 archivos .SYS). Las demás son variantes o controladores del medio/caché; no son todos controladores activos.

En los archivos instalados hay **1622 sitios de formas que el emulador actual admite**, observados en ejecución o alcanzados por el análisis de flujo, fuera de la cobertura v14, distribuidos en **17 módulos**. Entre los módulos cargados al BSOD suman 238 sitios. Esto es un inventario de posibles rutas, no una predicción de cuántos fallos ocurrirían.

## Prioridad: módulos instalados con sitios fuera de cobertura

| Módulo | Cargado al BSOD | Sitios sin cobertura con evidencia de flujo | Operaciones candidatas |
|---|---|---:|---|
| afd.sys | Sí | 238 | cmpxchg: 20, xadd: 218 |
| nwlnkipx.sys | No | 340 | xadd: 340 |
| tcpip.sys | No | 254 | xadd: 238, bswap: 15, cmpxchg: 1 |
| nwlnkfwd.sys | No | 227 | xadd: 222, cmpxchg: 5 |
| ipsec.sys | No | 152 | xadd: 150, cmpxchg: 2 |
| netbt.sys | No | 97 | xadd: 97 |
| psched.sys | No | 74 | xadd: 74 |
| ipfltdrv.sys | No | 70 | xadd: 70 |
| nwlnkspx.sys | No | 68 | xadd: 68 |
| nwlnknb.sys | No | 62 | xadd: 62 |
| lvcodek.sys | No | 18 | bswap: 18 |
| sonydcam.sys | No | 9 | bswap: 9 |
| nwlnkflt.sys | No | 5 | xadd: 5 |
| fips.sys | No | 3 | cmpxchg: 2, xadd: 1 |
| msircomm.sys | No | 2 | xadd: 2 |
| srv.sys | No | 2 | cmpxchg: 1, xadd: 1 |
| dxapi.sys | No | 1 | xadd: 1 |

## Casos que requieren una decisión distinta

Se buscaron XADD, CMPXCHG, BSWAP, INVLPG, INVD/WBINVD, acceso a CR4, CMPXCHG8B, CPUID, MSR/TSC, CMOV y extensiones MMX/SSE. No todas esas instrucciones son del 486: algunas son posteriores. UD2 se registra aparte como trampa deliberada, no como algo que deba emularse. CPUID y ciertas instrucciones pueden formar parte de pruebas de características protegidas por un manejador de excepción. No deben sustituirse sin revisar su uso.

Se conservan las formas de 8/16 bits, prefijos y otros casos que el shim actual no admite. Emular una forma de 32 bits no cubre automáticamente las otras. Las coincidencias en tablas/datos o solo por búsqueda de opcode tienen menos confianza y permanecen separadas en el inventario.

## Evitar que vuelva a ocurrir por una omisión del inventario

1. Incluir explícitamente los nuevos módulos en la selección de controladores del constructor; agregar entradas al JSON por sí solo no basta. Mantener guardas de identidad, RVA, bytes y contexto.
2. No eliminar una instrucción solo porque el análisis desde exports/entrypoints no la alcanza. Conservarla para revisión y buscar llamadas indirectas. La excepción de ESENT confirmó precisamente ese límite.
3. Revisar primero los módulos cargados y la instalación de red; después los candidatos de disco/almacenamiento, Plug and Play y los demás controladores del medio.
4. Validar también límites de páginas, RAM frente a MMIO, operandos, flags, fallos y política de procesador. Probar ambas rutas de CMPXCHG y casos de excepción antes de construir y arrancar otra copia.

## Artefactos

`inventory.json` conserva variantes, hashes, instrucciones y evidencia. `uncovered-sites.csv` permite revisar cada omisión. `candidate-catalog-not-applied.json` prepara las formas admitidas para una futura iteración, sin aplicarlas. `esent-unresolved-followup.json` conserva los 52 sitios de ESENT que el filtro v14 excluyó. Los binarios extraídos se guardan con hash en el nombre para reproducir el análisis.

El análisis estático no garantiza descubrir todo código generado, todos los destinos indirectos ni todas las rutas condicionadas por hardware. El resultado sí evita depender únicamente del subconjunto de DLL/controladores que v14 había seleccionado.

Verificación de alcance: los 130 .SYS PE instalados están presentes en el inventario por nombre y hash. Otros 15 archivos .SYS son módulos/datos DOS/NTVDM sin cabecera PE, registrados en non-pe-sys-accounting.json. Se verificaron aparte 142 fuentes de formato antiguo/no PE. No quedó ningún error de lectura, extracción o análisis pendiente.
