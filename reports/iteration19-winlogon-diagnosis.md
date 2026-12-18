# v19: fallo de Winlogon y prueba de control

Fecha: 2026-10-13 (America/New_York). Las lecturas de RAM fueron de solo lectura y de la instancia exacta de 86Box. No se reanudó ni reinició la v19 original.

## Fallo observado

La v19 original, PID 6572, registró a las 08:35:39 un bugcheck `0xC000021A` con parámetros `0xE1871868, 0x80, 0, 0`. El primer parámetro apunta al texto `Windows Logon Process`. En la RAM capturada tras la pausa, `winlogon.exe` (PID 168) estaba terminado y desvinculado de la lista de procesos, con estado de salida `0x80`. El kernel y shim v19 residentes se verificaron. Los contadores de la captura fueron `native_fallback=5`, `native_page_fault=5`, `cmpxchg8b=0`. El primer fallback fue `CPUID` en `KSecDD.sys` RVA `0xACA1`, pero ese mismo sitio se observó durante un arranque v17 con Winlogon vivo; no explica por sí solo este fallo. Los volcados de disco hallados eran idénticos a los históricos de v18. La memoria del proceso terminado ya había liberado tablas de páginas, de modo que no se recuperó una dirección o código de excepción interno de Winlogon/SFC. El mecanismo exacto que hizo terminar el proceso sigue sin demostrarse.

Evidencia: `v19-bugcheck-watch-20261013T123356Z`, `v19-paused-fatal-20261013T1238Z`, `v19-crash-artifacts-20261013T123439Z`.

## Comparación controlada

Se preparó una copia aislada del disco v18 cerrado, con el kernel v19 y el mismo `SP4.CAB` parcheado que v19, pero con `SFC.DLL` original tanto en `SYSTEM32` como en `DLLCACHE`. Los demás bytes relevantes, catálogos y logs se conservaron. El control (PID 7880) cargó el shim v19, mantuvo vivos Winlogon, Services y LSASS, inició `userinit.exe` y `Explorer.EXE` y llegó a las tareas RunOnce/MDAC de posinstalación. A las 09:19 no había nuevo bugcheck (`[0,0,0,0,0]`); `MDAC_TYP.EXE`, `Setup.exe` y `dasetup.exe` seguían activos y la barra de extracción había avanzado. Se verificó en RAM que Winlogon cargó `sfc.dll`; el disco contiene la versión original con SHA-256 `6088929b5e68c3bfb1961a724b7c5d9cbd2b95986dd0bdf807a736d5a4ddc8d6`.

Esta diferencia apunta con fuerza a la modificación de política de SFC introducida en v19. Es una inferencia experimental, no una localización de la instrucción exacta del fallo. La pantalla todavía mostraba las tareas posinstalación; no se ha declarado terminada la instalación ni comprobado el escritorio final.

La lectura de las 09:22 mantuvo los mismos procesos y bugcheck cero; `ud_count` subió de 3.646.684 a 3.830.456 y los contadores de instrucciones del shim también aumentaron. Confirma ejecución continua durante MDAC, aunque no prueba por sí sola que esa tarea termine.

Evidencia: `iteration19-sfc-control.json`, `v19-sfc-control-network-20261013T1301Z`, `v19-sfc-control-late-20261013T1307Z`, `v19-sfc-control-20261013T1311Z`, `v19-sfc-control-20261013T1319Z`, `v19-sfc-control-20261013T1322Z`.

## Medio y estado actual

Se generó `C:\Users\user\Downloads\Windows 2000 - 386 installer v20 experimental.iso` (SHA-256 `4d6944248d0c8e9b7951f4768fc33dfc105f70d74ad3a86a3861ec19deac4513`). Parte de v19 y reemplaza únicamente `I386/SFC.DL_` por la versión original; conserva el kernel v19 en los cab y el `SP4.CAB` de v19. Se verificaron rutas ISO/Joliet y catálogo de arranque. La ISO v19 y los discos de respaldo permanecen intactos. La ISO v20 está montada en la VM de control y figura en su `86box.cfg` para el siguiente arranque. La VM de control permanece encendida; la instancia original v19 ya no estaba abierta al comprobar los procesos a las 09:09.

La v20 reduce el riesgo observado en este arranque, pero aún requiere completar el escritorio y ensayar una instalación limpia. No demuestra aceptación de firmas de Microsoft ni inmunidad frente a otros fallos.

Evidencia: `iteration20-iso.json`, `vm/windows2000-386-v19-sfc-control/86box.cfg`.
