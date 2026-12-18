"""Bilingual technical history. Does not access the running guest."""
from pathlib import Path
import json,csv,io,html,hashlib,zipfile,re
R=Path(__file__).resolve().parent;O=R/'documentation/history-v1-v26'
def load(name):return json.loads((O/name).read_text(encoding='utf-8'))
M=load('collection-metadata.json');K=load('kernel-metadata.json');ISO=load('iso-manifest.json');MOD=load('modules-latest-kernel19.json')
def table(headers,rows):
    clean=lambda x:str(x).replace('|','\\|').replace('\n',' ')
    return '| '+' | '.join(headers)+' |\n| '+' | '.join('---' for _ in headers)+' |\n'+''.join('| '+' | '.join(clean(x) for x in row)+' |\n' for row in rows)+'\n'
def evidence(*names):return ' · '.join('['+n+'](../../'+n.replace(chr(92),'/')+')' for n in names)

# The prose below is a reconstruction from the preserved reports. Initial build
# statuses are kept separate from later observations and user confirmations.
H=[
(1,'Admisión de CPU en SETUPLDR','SETUPLDR CPU admission',
'Se cambió únicamente el opcode en el offset de archivo 0x1F2C6: 74 0B → EB 0B (JE → JMP). El byte correspondiente de la ISO está en 0x0BD512C6. Se conservó el medio original; se comprobaron ambos árboles ISO/Joliet y exactamente un byte diferente. Pasaron 524 casos de detector/rama. La VM independiente Am386DX40+387/32 MiB/ASUS ISA-386C llegó a cargar archivos de Setup. Luego quedó en Starting Windows 2000: el kernel MP llamó a KeBugCheckEx(0x5D,0x386,0,0,0). El primer prototipo usó un disco auxiliar GRUB4DOS con su corrección ATAPI BSWAP y 532 casos propios; esos casos no son pruebas del kernel Windows 2000.',
'Only the opcode at file offset 0x1F2C6 changed: 74 0B → EB 0B (JE → JMP). Its ISO byte is at 0x0BD512C6. The original medium was preserved; both ISO/Joliet views and an exact one-byte difference were checked. The detector/branch passed 524 cases. An independent Am386DX40+387/32 MiB/ASUS ISA-386C VM loaded Setup files, then stopped at Starting Windows 2000: the MP kernel called KeBugCheckEx(0x5D,0x386,0,0,0). The prototype used an auxiliary GRUB4DOS disk with its ATAPI BSWAP fix and 532 separate tests; these are not Windows 2000 kernel tests.',
['reports/iteration1-iso.json','reports/startup-diagnosis.json']),
(2,'Rechazo de familia en el kernel MP','MP kernel family rejection',
'NTKRNLMP cambió 75 0F → EB 0F en RVA/offset 0x15742E. Se recalculó el checksum PE en 0x128 (0x1A2D9A → 0x1A2E10), comprobando 2048 casos y el CAB por descompresión. Se superó el rechazo, pero apareció LOCK XADD en VA 0x804DC69B (RVA 0xDC69B), seguido de PHASE0_EXCEPTION 0x78 y excepciones anidadas al ejecutar XADD en la ruta de bugcheck. La pantalla inmóvil no significaba que el loader siguiera siendo el único problema.',
'NTKRNLMP changed 75 0F → EB 0F at RVA/file offset 0x15742E. The PE checksum at 0x128 was recomputed (0x1A2D9A → 0x1A2E10), with 2048 branch cases and CAB extraction verification. CPU rejection was passed, but LOCK XADD at VA 0x804DC69B (RVA 0xDC69B) caused PHASE0_EXCEPTION 0x78 and nested exceptions when the bugcheck path used XADD. The unchanged display did not mean the loader was still the only problem.',
['reports/iteration2-iso.json','reports/iteration2-diagnosis.json']),
(3,'Primer shim #UD residente','First resident #UD shim',
'Se construyeron los kernels UP y MP con manejador restringido para XADD/CMPXCHG de 32 bits, BSWAP e INVLPG mediante recarga CR3. El código se situó antes de .reloc para sobrevivir al recorte del loader; se conservaron estados y fallos nativos. Pasaron 7484 casos. La instalación superó el XADD inicial; el siguiente rechazo fue NTDLL RVA 0x8006, F0 0F B1 51 04, en modo usuario. La captura llegó a registrar 97113 XADD, 44554 CMPXCHG y 2736 vaciados TLB: contadores de ejecución, no casos de prueba.',
'Both UP and MP kernels received a restricted handler for 32-bit XADD/CMPXCHG, BSWAP, and INVLPG via CR3 reload. Code was placed before .reloc to survive loader truncation; saved state and native faults were preserved. There were 7484 passing cases. Setup passed the initial XADD; the next rejection was user-mode NTDLL RVA 0x8006, F0 0F B1 51 04. The capture recorded 97113 XADD, 44554 CMPXCHG and 2736 TLB flushes: execution counters, not test cases.',
['reports/iteration3-shim-tests.json','installer-v3/ntoskrnl.exe.manifest.json']),
(4,'Modo usuario y drivers por identidad','User mode and identity-guarded drivers',
'Se añadieron NTDLL, KERNEL32 y CSRSRV a base preferida y NTFS, VIDEOPRT y VGA a través de la lista de módulos. Se corrigió la obtención del ESP de usuario, se verificaron permisos de código/operandos y se preservó un marco de 128 bytes en el primer rechazo. Una espera de teclado en SETUPDD se distinguió de un fallo del kernel. Se preparó una partición FAT16 de exactamente 2048 MiB; el formato falló después en AUTOFMT RVA 0x961D, LOCK CMPXCHG.',
'Preferred-base NTDLL, KERNEL32 and CSRSRV sites were added, plus NTFS, VIDEOPRT and VGA through the module list. User ESP recovery, code/operand permissions and a 128-byte first-rejection frame were implemented. A SETUPDD keyboard wait was distinguished from a kernel failure. An exactly 2048 MiB FAT16 partition was prepared; formatting later failed at AUTOFMT RVA 0x961D, LOCK CMPXCHG.',
['reports/iteration4-keyboard-wait.json','reports/iteration4-format-fault.json']),
(5,'Formateador AUTOFMT','AUTOFMT formatter',
'Se admitieron 25 sitios de AUTOFMT; UFAT, UNTFS, ULIB y FMIFS no mostraron esas instrucciones en la auditoría citada. Pasaron 11662 casos UP+MP. El formato FAT16 de 2048 MiB terminó y Setup pasó a la lista/copia de archivos. El siguiente rechazo fue AUTOCHK RVA 0x790A. Una nota inicial dice 26 candidatos; el recuento validado posterior es 25, tras excluir una coincidencia de datos.',
'Twenty-five AUTOFMT sites were admitted; the referenced audit found none of those instructions in UFAT, UNTFS, ULIB or FMIFS. UP+MP passed 11662 cases. Formatting the 2048 MiB FAT16 volume succeeded and Setup moved to file listing/copying. The next rejection was AUTOCHK RVA 0x790A. An early note says 26 candidates; the later validated count is 25 after excluding a data match.',
['reports/iteration5-shim-tests.json','reports/iteration5-formatter-runtime.json']),
(6,'AUTOCHK y despacho equilibrado','AUTOCHK and balanced dispatch',
'Se añadieron los 25 sitios válidos de AUTOCHK y búsquedas equilibradas por RVA. Se excluyó el falso BSWAP ECX en RVA 0x2134 porque era parte de un DWORD reubicable. La copia de archivos terminó, pero HIVESYS.INF quedó en reintento de #PF: VA 0x804DB57B, operando 0xE100EE4C, PTE 0x003E6861. El shim exigía RW físico y MmAccessFault devolvía éxito sin cambiarlo. Se preservó la VM antes de corregirla.',
'The 25 valid AUTOCHK sites and balanced RVA dispatch were added. A false BSWAP ECX at RVA 0x2134 was excluded because it belonged to a relocatable DWORD. File copying completed, but HIVESYS.INF entered a #PF retry loop at VA 0x804DB57B, operand 0xE100EE4C, PTE 0x003E6861. The shim required hardware RW while MmAccessFault returned success without changing it. Evidence was preserved before repair.',
['reports/iteration6-hivesys-livelock.json','reports/iteration6-checkpoint.json']),
(7,'PTE MP y arranque del disco instalado','MP PTE handling and installed-disk boot',
'Para direcciones de supervisor del kernel MP se admitió la combinación presente+Write software+Dirty sin RW hardware, excluyendo COW/prototype; no se escribieron PDE/PTE. Pasaron 12276 casos y 384 comprobaciones específicas. La construcción de hives avanzó. El retorno al instalador se corrigió cambiando MENU.LST a root(hd0,0)/chainloader +1 en el auxiliar, preservando NTLDR/BOOT.INI. El kernel UP v7 cargó desde WINNT.1; después apareció STOP 1E/C000001D en KSecDD RVA 0xA013.',
'The MP supervisor path admitted present+software-Write+Dirty without hardware RW, excluding COW/prototype; PDE/PTE were not edited. There were 12276 passing cases plus 384 focused checks. Hive construction progressed. Repeated CD setup boot was corrected by changing the auxiliary MENU.LST to root(hd0,0)/chainloader +1, preserving NTLDR/BOOT.INI. The UP v7 kernel loaded from WINNT.1, then STOP 1E/C000001D occurred at KSecDD RVA 0xA013.',
['reports/iteration7-native-pte-evidence.json','reports/v7-installed-boot-correction/verification.json','reports/v7-installed-bsod-15988/bugcheck-analysis.json']),
(8,'KSecDD','KSecDD',
'Se cubrieron CMPXCHG RVA 0xA013 y XADD RVA 0xA69F de KSecDD por identidad exacta; el archivo del driver no cambió. Pasaron 12724 casos. Una copia preservada arrancó con shim v8 verificado, pero después falló WIN32K RVA 0x73D63, LOCK XADD. Una lectura secundaria de CR4 durante el diagnóstico sobrescribió los datos globales del bugcheck: se distinguieron causa inicial y cascada.',
'KSecDD CMPXCHG RVA 0xA013 and XADD RVA 0xA69F were covered by exact identity; the driver file was unchanged. There were 12724 passing cases. A preserved copy booted with resident v8 verified, then failed at WIN32K RVA 0x73D63, LOCK XADD. A secondary CR4 diagnostic read overwrote global bugcheck data; the initial cause was separated from the cascade.',
['reports/iteration8-ksec-catalog.json','reports/v8-installed-bsod-8788/bugcheck-analysis.json']),
(9,'WIN32K y CR4 diagnóstico','WIN32K and diagnostic CR4',
'Se incorporaron 48 sitios de WIN32K (43 XADD, 2 CMPXCHG, 3 BSWAP). Dos lecturas CR4 por kernel se desviaron a thunks que devuelven EAX=0 solo en familia 3 y ejecutan la lectura original en otras familias. UP: 0x21668/0x30B8F; MP: 0x2289E/0x32A07. Pasaron 14484 casos del shim y 1024 CR4. Después hubo C0000135/WINSRV: el archivo existía, pero se descubrió una variante UP de KERNEL32 con CMPXCHG en 0xB609 frente al LOCK CMPXCHG de la otra variante en 0xB608.',
'WIN32K gained 48 sites (43 XADD, 2 CMPXCHG, 3 BSWAP). Two CR4 reads per kernel were redirected to thunks returning EAX=0 only on family 3 and executing the original read on other families. UP: 0x21668/0x30B8F; MP: 0x2289E/0x32A07. The shim passed 14484 cases and CR4 passed 1024. C0000135/WINSRV followed: the file existed, but an installed UP KERNEL32 variant used CMPXCHG at 0xB609 instead of the other variant’s LOCK CMPXCHG at 0xB608.',
['reports/iteration9-win32k-catalog.json','reports/iteration9-cr4-tests.json','reports/v9-setup-restarted-23280/setup-restart-analysis.json']),
(10,'Variantes UP y copia al escribir','UP variants and copy-on-write',
'Se añadió cobertura de variantes instaladas y un wrapper restringido de MmAccessFault para privatizar páginas COW de usuario mediante el administrador nativo. No se simula globalmente CR0.WP ni se editan PTE a ciegas. Pasaron 16892 casos. Se observó Setup gráfico Please wait y se superó el error WINSRV anterior. Permanecieron excepciones CMPXCHG8B en NTDLL; la integridad de código residente WINTRUST/MSVCRT y otras DLL se contrastó para no atribuir lentitud a corrupción sin evidencia.',
'Installed variants and a restricted MmAccessFault wrapper were added to privatize user COW pages through the native memory manager. This is not global CR0.WP emulation or arbitrary PTE editing. There were 16892 passing cases. Graphical Setup reached Please wait and passed the previous WINSRV failure. NTDLL CMPXCHG8B exceptions remained; resident WINTRUST/MSVCRT and other DLL code was compared to avoid attributing slowness to unproven corruption.',
['reports/iteration10-status.json','reports/iteration10-cow-tests.json','reports/iteration10-indirect-integrity.json']),
(11,'CMPXCHG8B de NTDLL y LSASS','NTDLL CMPXCHG8B and LSASS',
'La excepción de LSASS en 0x77FBB232 se identificó como LOCK CMPXCHG8B [EBP]. Se admitieron tres sitios exactos de NTDLL: VA 0x77FBB1F4/216/232, RVA 0x3B1F4/0x3B216/0x3B232. Se corrigió también el ciclo de escritura de comparación fallida. La revisión final pasó 18580 casos y mantuvo LSASS vivo, con los eventos LSA_RPC_SERVER_ACTIVE y SC_AutoStartComplete señalados. Versiones anteriores a la corrección de escritura se conservan separadas en los informes before-writeback.',
'LSASS’s exception at 0x77FBB232 was identified as LOCK CMPXCHG8B [EBP]. Three exact NTDLL sites were admitted: VA 0x77FBB1F4/216/232, RVA 0x3B1F4/0x3B216/0x3B232. The failed-comparison write cycle was also corrected. The final revision passed 18580 cases and kept LSASS alive with LSA_RPC_SERVER_ACTIVE and SC_AutoStartComplete signaled. Reports marked before-writeback preserve earlier revisions separately.',
['reports/iteration11-lsass-fix.json','reports/iteration11-cx8-catalog.json']),
(12,'Control LFH desactivado','LFH-disabled control',
'Se mantuvo el kernel v11 y se cambió UseLowFragHeap de 1 a 0 en la copia y HIVESFT.INF. Fue una prueba de política, no otra ampliación del shim. LSASS usó heap clásico y no hubo CX8 emulado en la captura comparada. La comparación respalda el mecanismo LFH/CX8, sin probar un aumento de velocidad global ni finalización.',
'The v11 kernel was retained and UseLowFragHeap changed from 1 to 0 in the copy and HIVESFT.INF. This was a policy control, not another shim expansion. LSASS used the classic heap and no CX8 emulation was observed in the compared capture. This supports the LFH/CX8 mechanism without establishing total speedup or completion.',
['reports/iteration12-lfh-off.json','reports/lsass-lfh-selection/report.json']),
(13,'LFH condicionado a CX8 real','LFH gated by actual CX8',
'Se conservó el opt-in del registro y se modificó LSASRV: hook RVA 0x359C3, thunk 0x6E560; solo solicita LFH si el opt-in está activo y SharedUserData[0x7FFE0276] anuncia CX8 real. Se retiró únicamente la relocación del operando desplazado en RVA 0x359C5 y se usó call/pop para el dato de módulo. Pasaron 144 casos en tres bases. Kernel v11 intacto. Después de alcanzar el último catálogo SVCPACK se produjo una excepción de SHLWAPI en 0x70AAB2DD, LOCK CMPXCHG, que motivó v14.',
'Registry opt-in was preserved and LSASRV modified: hook RVA 0x359C3, thunk 0x6E560. LFH is requested only when opt-in is enabled and SharedUserData[0x7FFE0276] reports real CX8. Only the displaced operand relocation at RVA 0x359C5 was removed; module data uses call/pop addressing. There were 144 cases across three bases. Kernel v11 stayed unchanged. After the final SVCPACK catalog, SHLWAPI failed at 0x70AAB2DD, LOCK CMPXCHG, motivating v14.',
['installer-v13/lfh-policy.json','reports/iteration13-wait-followup.json']),
(14,'DLL de Setup y CMPXCHG fallido','Setup DLLs and failed CMPXCHG',
'Se auditaron 1010 PE/797 DLL y se validaron 1142 sitios en 22 registros de variantes. Se incorporó SHLWAPI y se corrigió el ciclo de escritura de CMPXCHG fallido, manteniendo la política LSASRV de v13. Pasaron 34140 casos. v14 alcanzó Installing Devices (primera observación 10 de octubre 00:56:38 EDT), pero después cayó en AFD RVA 0x125E6, LOCK XADD. Se recuperó además una excepción histórica de services.exe en ESENT RVA 0x60F4D, LOCK XADD, fuertemente vinculada al error de configuración de seguridad, aunque sin una pila completa.',
'The audit covered 1010 PE images/797 DLLs and validated 1142 sites in 22 variant records. SHLWAPI was added and the failed-CMPXCHG write cycle corrected, preserving v13 LSASRV policy. There were 34140 passing cases. v14 reached Installing Devices (first observation October 10, 00:56:38 EDT), then failed at AFD RVA 0x125E6, LOCK XADD. A historical services.exe exception at ESENT RVA 0x60F4D, LOCK XADD, was also recovered and strongly associated with the security setup error, but without a complete stack.',
['reports/iteration14-summary.json','reports/v14-security-20261010T0647/diagnostico.md']),
(15,'Primera ampliación preventiva de drivers','First preventive driver expansion',
'La auditoría preservó 790 imágenes únicas, 130 SYS PE instalados y candidatos que debían validarse. Se incorporaron 2014 sitios de 37 imágenes, incluidos AFD 0x125E6, los 52 ESENT revisados y TCPIP CMPXCHG8B 0x148B9. Se amplió realmente la selección del constructor y se equilibró el despacho de drivers. Pasaron 67344 casos. Una segunda BSOD de AFD en RVA 0x1166D demostró que la alcanzabilidad estática anterior había omitido una ruta real.',
'The audit preserved 790 unique images, 130 installed SYS PE files and candidates requiring validation. It added 2014 sites from 37 images, including AFD 0x125E6, 52 reviewed ESENT sites and TCPIP CMPXCHG8B 0x148B9. The builder’s actual module selection was expanded and driver dispatch balanced. There were 67344 passing cases. A second AFD BSOD at RVA 0x1166D demonstrated that earlier static reachability had missed a real path.',
['reports/iteration15-summary.json','reports/v15-bsod-20261011T1408/diagnostico.md']),
(16,'Cobertura ampliada y pruebas por cada sitio','Expanded coverage and per-site tests',
'Se añadieron 188 sitios de 16 imágenes; AFD quedó con 276 instrucciones canónicas cubiertas. Se revisaron alias de prefijos, solapamientos y 13 contextos no resueltos; no se convirtieron datos en código. Pasaron 71060 casos iniciales y 87980 casos adicionales de todos los 2323 sitios de 43 imágenes de drivers en ambos kernels, además de 33 casos de características. Se impuso una comprobación de matriz ligada a los hashes de futuras ISOs. Al habilitar el logo se observó saturación DPC de BOOTVID: 118/120 muestras dentro del dibujo, período solicitado 50 ms.',
'An additional 188 sites from 16 images were added; AFD reached 276 canonical covered instructions. Prefix aliases, overlaps and 13 unresolved contexts were reviewed rather than treating data as code. Initial tests passed 71060 cases, followed by 87980 additional cases for all 2323 sites from 43 driver images across both kernels and 33 feature cases. Future builds gained a hash-bound matrix gate. With the logo enabled, BOOTVID DPC saturation was observed: 118/120 samples inside drawing, requested period 50 ms.',
['reports/iteration16-informe.md','reports/iteration16-pruebas-drivers.md','reports/v16-bootvid-investigation-20261011T2009/diagnostico.md']),
(17,'Logo conservado con animación de 200 ms','Logo retained with 200 ms animation',
'Se cambió solo el período periódico de 50 a 200 ms, no el retardo inicial ni el logo. Pasaron 157760 casos, incluidos 384 de animación. El período residente se comprobó y las muestras mostraron ejecución fuera de BOOTVID. El asistente apareció a las 05:01 EDT del 12 de octubre tras SP-FD72D.CAT. Más tarde fallaron MSDTC/dllhost/setup en TxfAux, y update.exe; los drivers SYS no cubrían automáticamente estos EXE/DLL. También se documentaron errores Indeo/WMI, timeouts y restauración del kernel en disco. GUI mode Setup has finished no implicó escritorio sano ni siguiente arranque correcto.',
'Only the periodic animation interval changed from 50 to 200 ms; the initial delay and logo stayed intact. Tests passed 157760 cases, including 384 animation cases. Resident period was verified and samples showed execution outside BOOTVID. The wizard appeared at 05:01 EDT on October 12 after SP-FD72D.CAT. Later MSDTC/dllhost/setup failed in TxfAux, and update.exe also failed; SYS coverage did not automatically cover these EXEs/DLLs. Indeo/WMI errors, timeouts and on-disk kernel restoration were documented. GUI mode Setup has finished did not imply a healthy desktop or correct next boot.',
['reports/iteration17-informe.md','reports/v17-first-wizard-observation.json','reports/v17-setup-final-error-20261013T0402/diagnostico.md']),
(18,'TxfAux, update, SP4.CAB y ensayo SFC','TxfAux, update, SP4.CAB and SFC experiment',
'Se agregaron 159 sitios TxfAux (134 LOCK XADD/25 LOCK CMPXCHG) y 13 sitios de tres update.exe extraídos sin ejecutarlos de seis paquetes. Se reconstruyó SP4.CAB: dos kernels reemplazados y otros 156 miembros idénticos. Se ensayó una política SFC privada limitada por SHA-256; no era una firma Microsoft ni una aceptación global de WinVerifyTrust. Pasaron 175334 casos offline, pero la validación de instalación/confianza quedó pendiente. Al reanudar la copia cayó TCPIP RVA 0x45BAD, que ya estaba catalogado: el despachador consultaba una lista de arranque obsoleta.',
'Added 159 TxfAux sites (134 LOCK XADD/25 LOCK CMPXCHG) and 13 sites from three update.exe variants extracted without execution from six packages. SP4.CAB was rebuilt: two replaced kernels, 156 other members identical. A private SHA-256-limited SFC policy was tried; it was neither a Microsoft signature nor a global WinVerifyTrust override. Offline tests passed 175334 cases, but installation/trust validation remained pending. The resumed copy failed at TCPIP RVA 0x45BAD, already cataloged: dispatch was consulting a stale boot-module list.',
['reports/iteration18-informe.md','reports/v18-bsod-20261013T0520/diagnostico.md']),
(19,'Lista activa de módulos y fallo de Winlogon','Active module list and Winlogon failure',
'Se dio prioridad a PsLoadedModuleList, con respaldo a KeLoaderBlock si la lista activa no estaba preparada o no contenía el módulo. Pasaron 175358 casos, con 24 casos adicionales de coexistencia de listas. Se verificó el shim residente. Después hubo C000021A: Winlogon terminó con estado 0x80. No se recuperó la instrucción interna causante. Un control con kernel v19, SP4.CAB corregido y SFC original mantuvo Winlogon/LSASS/Services vivos y llegó a Explorer/RunOnce. Esto implicó fuertemente la modificación SFC, sin una traza que localizara su fallo exacto.',
'PsLoadedModuleList became the first choice, with KeLoaderBlock fallback when the live list was unavailable or lacked the module. Tests passed 175358 cases, including 24 extra coexistence cases. Resident shim was verified. C000021A followed: Winlogon exited with status 0x80. Its internal faulting instruction was not recovered. A control using kernel v19, corrected SP4.CAB and original SFC kept Winlogon/LSASS/Services alive and reached Explorer/RunOnce, strongly implicating the SFC modification without locating its exact defect.',
['reports/iteration19-dispatch-fix.md','reports/iteration19-winlogon-diagnosis.md']),
(20,'Retirada de la política SFC experimental','Experimental SFC policy withdrawn',
'La ISO partió de v19 y reemplazó únicamente I386/SFC.DL_ por SFC original. Se conservaron los kernels v19 y SP4.CAB corregido. El control continuó tareas MDAC/RunOnce sin el bugcheck previo. No se declara que las firmas de los kernels modificados sean aceptadas ni que SFC quede resuelto universalmente; la política propia ya no forma parte del medio más reciente.',
'Starting from v19, the ISO replaced only I386/SFC.DL_ with original SFC. Kernels v19 and corrected SP4.CAB remained. The control progressed through MDAC/RunOnce without the previous bugcheck. Modified-kernel signature acceptance and universal SFC correctness are not claimed; the private policy is no longer in the latest medium.',
['reports/iteration20-iso.json','reports/iteration19-sfc-control.json']),
(21,'IDE PCI, ISA e InPort','PCI IDE, ISA and InPort',
'Se añadieron INTELIDE/PCIIDE e INPORT al disco, servicios y asociaciones críticas derivadas de MSHDC.INF; 190 valores y 36 IDs se comprobaron con preservación semántica y libhivex independiente. PCIIDEX ya estaba presente; no bastaba con copiar miniports. TXTSETUP/DOSNET/HIVESYS incluyeron copia/servicios e INPORT.SY_. La ruta ISA/ATAPI se conservó. La preparación mantuvo ATC1762/Am5x86/logibus. Un ensayo posterior Mendocino/370SLM siguió dando 7B: la simple presencia de los IDE no resolvía la enumeración del bus.',
'INTELIDE/PCIIDE and INPORT were added to the disk with services and critical bindings derived from MSHDC.INF; 190 values and 36 IDs were checked with semantic preservation and independent libhivex readback. PCIIDEX was already present; copying miniports alone was insufficient. TXTSETUP/DOSNET/HIVESYS gained copy/service entries and INPORT.SY_. ISA/ATAPI remained available. Preparation retained ATC1762/Am5x86/logibus. A later Mendocino/370SLM trial still gave 7B: IDE driver presence did not solve bus enumeration.',
['reports/iteration21-notas.md','reports/v21-mendocino-stop7b-20261013T1853Z/diagnostico.md']),
(22,'Prueba de ruta BIOS/ARC','BIOS/ARC path test',
'Fue una nueva copia/configuración de disco, no una ISO nueva: reutilizó ISO v21. Se probó ruta multi(0)disk(0)rdisk(1)partition(1) para aislar el auxiliar y la firma ARC con ide_pci. El disco principal inicial era idéntico al origen. El manifiesto de preparación no acredita por sí solo un arranque exitoso.',
'This was a new disk/configuration variant, not a new ISO: it reused ISO v21. A multi(0)disk(0)rdisk(1)partition(1) path with ide_pci was prepared to isolate helper-disk and signature-ARC issues. The initial main disk matched its source. The preparation manifest alone does not establish a successful boot.',
['reports/iteration22-portable-boot.json']),
(23,'Disco autoarrancable y escritorio en 386','Self-boot disk and 386 desktop',
'También reutilizó ISO v21. Se puso Windows como único maestro IDE 0:0; se añadieron NTLDR, NTDETECT y BOOT.INI en la raíz, código MBR en los primeros 440 bytes y marca activa, preservando firma y tabla restante. El usuario aportó la captura de escritorio y Propiedades con Windows 2000 SP4/80386-D1/~32 MiB. Esto acredita el hito de escritorio en esa instalación reparada; no una instalación limpia reproducida desde la ISO final. El ratón aún fallaba.',
'This also reused ISO v21. Windows became the sole IDE 0:0 master; root NTLDR, NTDETECT and BOOT.INI, the first 440 MBR boot-code bytes and the active flag were added while preserving the disk signature and remaining partition table. The user supplied a desktop/System Properties image showing Windows 2000 SP4/80386-D1/~32 MiB. This establishes a desktop milestone for the repaired installation, not a clean install reproduced from the final ISO. Mouse input was still broken.',
['reports/iteration23-self-boot.json']),
(24,'PCI.SYS disponible y Start=0','PCI.SYS available and Start=0',
'Se copió PCI.SYS y activó Services\\PCI\\Start=0 en ambos ControlSets; la ISO también cambió su copia de TXTSETUP y HIVESYS. InPort se eligió como prueba explícita en vez de confundirlo con Logitech bus. Los primeros ensayos coincidieron con cambios manuales de discos/placa y no eran controles válidos. Una configuración fija permitió luego identificar que los drivers cargados no tenían dispositivos PCI vinculados. La ISO v24 fue retirada al construir v26, conservando su hash/manifiesto y las fuentes de modificación.',
'PCI.SYS was copied and Services\\PCI\\Start=0 set in both ControlSets; the ISO changed its TXTSETUP copy entry and HIVESYS setting too. InPort was selected explicitly rather than conflating it with Logitech bus. Initial tests overlapped manual disk/board changes and were not valid controls. A fixed configuration later showed loaded drivers without bound PCI devices. ISO v24 was removed when building v26; its hash/manifest and patch sources remain documented.',
['reports/iteration24-pci-inport.json','reports/iteration24-pci-iso.json']),
(25,'Vinculaciones del bus PCI y puente ISA/EISA','PCI root and ISA/EISA bridge bindings',
'Se añadieron CDD *pnp0a03→PCI y pci#cc_0601/pci#cc_0602→isapnp, clase System. En el disco fueron 4+8 valores entre dos ControlSets. El PCI raíz permitió montar el disco y llegar a Windows en Supermicro 370SLM con Mendocino y Samuel. El puente ISA resolvió nodos de teclado/InPort sin recursos: el campo de problema pasó de 12 a 0 y aparecieron recursos. El usuario confirmó teclado e InPort; posteriormente PS/2. No se cambió kernel/HAL ni bytes de drivers. v25 conserva dos revisiones históricas (PCI raíz y luego ISA); el hash final se indica en la tabla de medios.',
'CDD bindings *pnp0a03→PCI and pci#cc_0601/pci#cc_0602→isapnp were added with the System class. The disk received 4+8 values across two ControlSets. Root PCI binding allowed boot-device mounting and Windows on Supermicro 370SLM with Mendocino and Samuel. ISA binding resolved keyboard/InPort nodes lacking resources: inferred problem field changed from 12 to 0 and resources appeared. The user confirmed keyboard/InPort, then PS/2. Kernel/HAL and driver bytes were unchanged. v25 has two historical revisions (PCI root, then ISA); the media table identifies the final hash.',
['reports/iteration25-summary.json','reports/v24-isa-binding-20261014T0410Z/diagnostico.md']),
(26,'Ratón serie Microsoft verificado','Microsoft serial mouse verified',
'La nueva instancia SERENUM Mouse mostraba *PNP0F01/SERIAL_MOUSE sin Service ni clase. Se añadieron ambas asociaciones CDD→sermouse, clase Mouse (8 valores en dos ControlSets). RAM confirmó Serial→serenum→sermouse→Mouclass; el usuario confirmó movimiento y clics tras capturar el ratón. La ISO v26 incorpora las asociaciones en HIVESYS y *PNP0F01 en TXTSETUP. Mantiene kernels/CAB/SFC de v25 y no se reinició la VM al crearla. Otros protocolos serie y bus clásicos no se declaran reparados. v26 no tiene una instalación limpia completa validada.',
'A new SERENUM Mouse instance exposed *PNP0F01/SERIAL_MOUSE without Service or class. Both CDD→sermouse bindings were added with the Mouse class (8 values across two ControlSets). RAM confirmed Serial→serenum→sermouse→Mouclass; the user confirmed movement and clicks after capture. ISO v26 incorporates these bindings in HIVESYS and *PNP0F01 in TXTSETUP. It retains v25 kernels/CAB/SFC and did not require a VM restart to build. Other serial protocols and classic bus mice are not claimed fixed. A full clean install from v26 is not validated.',
['reports/iteration26-summary.json','reports/v24-serial-binding-20261014T0437Z/diagnostico.md'])]

ES=r'''# Windows 2000 USP5.1 sobre 80386: historial técnico v1–v26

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

{{HISTORY}}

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

{{FAULTS}}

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

{{BINDINGS}}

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

{{KERNELS}}

{{MODULES}}

{{ISOS}}

## Pendientes y criterios que siguen abiertos

Falta completar y documentar una instalación limpia repetible desde v26 en disco vacío, con verificación de kernel instalado/residente y fuentes de recuperación después de Setup/SFC/RunOnce, reinicio en frío, COM+/MSDTC/WMI/actualizaciones y aplicaciones básicas. Falta una matriz de placas/controladores suficientemente amplia para afirmar «todas las placas». El escritorio mostrado no garantiza que cada componente dañado en un intento previo haya quedado reparado.

Siguen fuera de una garantía general SMP, operandos MMIO/cruce de página, binarios arbitrarios reubicados, código generado, variantes no catalogadas y hardware físico. Los 13 contextos conservados y demás candidatos excluidos deben consultarse antes de ampliar cobertura. La política SFC retirada no se presenta como solución vigente. El parche UART necesita compilación/ensayo completo si se decide incorporarlo. Bus clásicos y otros protocolos serie siguen pendientes.

Esta documentación preserva errores, correcciones y resultados contradictorios cuando existieron. Un futuro parche debe partir del binario/hash correcto y de evidencia nueva, no de la promesa de que nunca habrá otra BSOD.
'''

EN=r'''# Windows 2000 USP5.1 on 80386: technical history v1–v26

Retrospective documentation for October 7–14, 2026. Cutoff: ISO v26, built October 14 at 00:49 EDT (04:49 UTC). Guest-log dates, sometimes 1992, are not treated as real dates. This documentation work read existing files; it did not launch, pause or modify the VM.

## Scope, results and evidence

A Windows 2000 SP4/USP5.1 desktop was reached with an 80386-D1 CPU in 86Box. The route required successive iterations and repairs to preserved copies of an existing installation. That installation also booted on Supermicro 370SLM with Mendocino and Samuel; keyboard, Microsoft InPort, PS/2 and Microsoft serial input were physically confirmed. This does not certify every motherboard, peripheral or installed service, or a clean v26 installation.

This history distinguishes five states: static candidate, validated/compiled site, passing offline test, observed execution, and physical user confirmation. A candidate list is not an applied patch. Opcode tests are not full driver execution. GUI mode Setup has finished does not establish a healthy desktop or successful next boot. Build-time reports may say a version was not booted while later observations record its execution; those chronological states are kept separate.

Reconstruction uses 30 canonical kernel manifests from v3–v11 and v14–v19, build/diagnostic reports, scripts, catalogs, JSONL histories and human confirmations in this chat. It is not a literal transcript of every turn. Selected original evidence is preserved in source-evidence.zip with its hash index. Commercial binaries, RAM and disks are referenced by path/hash rather than duplicated in this documentation package.

## Reading the appendices

- `sites-unique.csv`: every distinct site by module, SHA-256, RVA, bytes and domain; includes verified file offset, first/last manifest iteration and admitting kernels.
- `sites-history.csv.gz`: every compiled record from every preserved canonical manifest. Repetition across UP/MP or iterations is not a new failure.
- `CATALOGUE-SITES.md` and `index.html`: readable catalog and local search by module, instruction or address.
- `kernel-metadata.json`: hooks, #UD/#PF paths, CR4/COW/animation thunks, hashes, sizes, counters and relocation location for each kernel. Complete implementation bytes remain in archived source/manifests/assembly where preserved.
- `direct-patches.csv/json`: before/after bytes and offsets for direct loader/kernel/LSASRV/SFC control-flow changes. This is a control-site table, not a bytewise diff of entire PE/CAB sections; structural changes are recorded by builders/manifests.
- `iso-manifest.csv/json`: media and disk-variant identity v1–v26. v22/v23 reused ISO v21.
- `rejected-manifest-records.json`: builder-rejected sites. Unresolved contexts, exclusions and broader audit are also preserved in the ZIP; this list does not replace that audit.
- `source-index.json` and `source-evidence.zip`: selected sources with original hash and archived UTF-8 text hash, with product keys redacted. This is not a standalone kit containing every dependency/binary required to build Windows.

## Source and hardware

Source: `C:\Users\user\Downloads\Windows 2000 (SP4).iso`, 594280448 bytes, SHA-256 `75ae5e4980e074377d3f0c2ab2e82dff0e3f80400da13c8e2d5a1479d2ccda1f`. Although named SP4, it contains USP 5.1.2195.24 060712 and mixed revisions. NTOSKRNL/NTKRNLMP are 5.0.2195.7376; Standard PC HAL is 5.0.2195.6655; NTDLL 5.0.2195.7027; KERNEL32 5.0.2195.7135; UNIPROC WIN32K 5.0.2195.7397. Operational identity is tied to SHA-256 and PE headers, not name/version alone.

Initial configuration: Am386DX40+387, one CPU, 32 MiB, ASUS ISA-386C, ISA VGA/IDE, dynamic recompiler disabled and clock synchronization off. The first HDD was 2016 MiB; later an exactly 2048 MiB FAT16 partition was created. Board/video settings changed during testing; measurements are not all attributed to identical hardware. Later configurations included c747/Cirrus, ATC1762/Am5x86, and Supermicro 370SLM with 128 MiB and Mendocino or Samuel.

NT4 and Me supplied design/test references, not blindly reused offsets, kernels or structures. The XP/486 experiment was later used to compare recovery sources. No 86Box success is extrapolated to physical hardware or SMP.

86Box 5.2 build 8000 executable: `emulator52/86Box.exe`, SHA-256 `3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9`. The separately prepared UART patch did not replace this executable.

## Address conventions and modification types

An RVA is relative to a loaded PE image; VA = actual base + RVA. File offsets are derived from PE sections, not assumed equal to RVAs. Absolute ISO offsets depend on that medium’s version and file extent. A dump VA is not portable to another load. All 56736 historical catalog records have file offsets calculated against a source binary whose SHA-256 and instruction bytes were verified during documentation.

There are three different interventions: direct loader/kernel/DLL modifications, coverage of an original instruction through the #UD shim, and registry/INF/boot/hardware changes. AFD, TCPIP, WIN32K, KSecDD, TxfAux and update generally retained their original binary bytes: the modified kernel admits their sites. Describing all of them as in-place opcode patches would be incorrect. PCI/mouse binding changes are not 486 instruction patches either.

## Iteration history

{{HISTORY}}

## Shim architecture and instruction semantics

`build_kernel_386.py` generates resident 386 code for both kernels; the MP kernel may participate in Setup, but shim admission still requires one processor. Real CPU-family identity is preserved. Other families and SMP retain native handling. The audited entry uses the saved frame and native exception/return paths; CLI is not executed from user mode.

For these exact source binaries, KPCR CpuType is at FS:0x138. In the audited entry frame, EIP/CS/EFLAGS are at 0x68/0x6C/0x70 and user ESP at 0x74; EAX/ECX/EDX/EBX/EBP/ESI/EDI are at 0x44/0x40/0x3C/0x5C/0x60/0x58/0x54. These are build/entry-specific offsets, not a universal NT ABI. The arithmetic flag mask is 0x8D5.

XADD stores the sum in the destination, returns its old value in the source register and reproduces CF/PF/AF/ZF/SF/OF. CMPXCHG compares the accumulator with the destination and preserves success/failure semantics; failure returns the observed value to the accumulator and retains the original memory write cycle. That matters for protection/COW even when the final value is unchanged. BSWAP uses XCHG AL,AH / ROL EAX,16 / XCHG AL,AH and restores original flags. INVLPG uses conservative CR3 reload under the admitted paging configuration. CMPXCHG8B compares EDX:EAX with eight bytes, stores ECX:EBX or returns the old value, changes only ZF and validates the whole operand before writing.

Emulated atomicity relies on interrupt exclusion on one CPU and ordinary RAM. It is not SMP LOCK, arbitrary DMA/NMI atomicity or MMIO emulation. Out-of-range/low/invalid operands, large pages, altered bytes, wrong identities and unsupported forms are rejected. Cross-page operands are tested as rejection/fallback, not claimed emulated. Missing/protected pages use native #PF before retry; EIP is not advanced and half an operation is not committed.

Initially user DLL sites were matched by preferred base and bytes; later TxfAux/update coverage adds PE base/size/checksum/timestamp guards. Arbitrarily rebased DLLs and generated code are not universally covered. Drivers use actual base, name, checksum, image size and bytes, balanced dispatch and exact alternatives. v19 prefers the live module list and falls back to the boot list: a catalog entry was insufficient if module lookup selected a stale list.

## Paging, COW and CR4

v11 did not introduce the problematic LFH selection: the original ISO already set UseLowFragHeap=1. LSASRV requested LFH without checking CX8 and NTDLL executed CAS64 during captured allocations. v12 isolated that selection; v13 retained opt-in but required the actual feature, preserving the classic heap on 386/486 without CX8. No fictional CX8 feature is advertised to enable Pentium paths.

The 386 lacks the 486 supervisor-write protection supplied by CR0.WP. v6’s problem involved an MP supervisor PTE with logical Write (0x800) and Dirty (0x40) but no hardware RW (0x2). Native paths were checked at 0x8044C15C/0x8044C180 and the OR 0x42 marking at 0x8044F4FC. v7 admitted only the validated combination without editing page tables.

v10 wrapped the page-fault call to the memory manager: UP call RVA 0x67CE6 to MmAccessFault 0x495DE; MP call 0x6B09A to 0x4BFC0. After native success and under its guards, it privatizes a user COW page through another native call, preserving arguments and propagating failures. An unchanged native COW counter in selected observations does not establish corruption or universal absence of COW work. The wrapper does not implement complete WP protection for every driver.

v9 CR4 thunks intervene in only two diagnostic reads per kernel, save/restore EFLAGS and reproduce the original store. Family 3 returns zero; other families execute MOV EAX,CR4. Eight other operational reads and thirteen writes per kernel stayed intact. CPUID/MSR/CR4/INVD/WBINVD and optional extensions were not indiscriminately replaced; concrete feature guards and SEH continuations were tested.

## Decisive failures: addresses and confidence

{{FAULTS}}

C000001D/C000001E and a slow screen are insufficient to assign a cause: module, bytes, context and guards were compared. DTCSETUP.CAT 0x800B0110, export/encinst exit 1 and WMI/Indeo errors remained separate from positively identified instruction faults. Indeo DllRegisterServer returned 0x8007000E; LDAP/WMI reported 0x80040154 and 0x80041013. There was insufficient context to call these demonstrated 486 faults, and they were not repaired merely by hiding messages.

## Catalogs, timing and boot logo

The 324 SVCPACK.INF entries are list positions, not total Setup percentage or every system catalog. v14 also processed NT5INF/NT5/NT5PRTX/NT5IIS/MAPIMIG/CJIME/FP4/IMS/MQEXCHNG/PHIME/PYIME and others. Restarting a copy could reprocess records; historical CATMAST names are not new executions. New suffixes, CatRoot/log sizes and hashes were compared using FAT16 rb reads and UTC JSONL observations.

One v17 interval advanced 24 positions in 46 minutes (~115 s/position), not a permanent rate. The first v14 wizard observation was 30.862 hours after its visible boot, but the transition is only bounded between observations. v17’s wizard was observed October 12 at 05:01 EDT. Installing Devices/Registers components/Saves settings bars represented different work; visual percentages and 86Box speed did not measure total work remaining.

The 50 ms animation monopolized DPC execution; v17 changed it to 200 ms. UP site RVA 0x1D1DF, KeSetTimerEx target 0x2B492; MP 0x1E239, target 0x2CA46. The thunk changes the periodic argument while preserving the 50 ms initial delay and white logo/blue bar. Thunk location and CALL displacement change by version; the metadata table gives exact values.

RunOnce analysis in SETUPAPI identified the call at RVA 0x4424C, check at 0x4426B and message 0xF255. It computes (N+5)*120000 ms within the valid range, falling back to 2400000 ms (40 minutes). The historical call argument was not recovered, so that episode was not assigned an exact 40-minute timeout. Guest and wall-clock time can differ.

During Saves settings, two v17 captures separated by 109.14 host seconds/98.76 guest seconds attributed 97.75% of guest CPU time to setup.exe and 0.39% to System. Heap/string code, then WINTRUST/CRYPT32, was sampled; an SFC CALL at RVA 0x9713 resolved to the resident WinVerifyTrust export. This supports trust/protected-file work during that interval, not a full stack or a proven retry loop per rejected signature. Emulation advanced ~90.5% of host time in that interval, insufficient alone to explain all phase hours. Evidence: reports/v17-saves-work-20261013-b/diagnostico.md.

## Kernel restoration, SP4.CAB and withdrawn SFC policy

Through v17, individual I386/NTOSKRNL.EX_ and NTKRNLMP.EX_ were replaced, but SP4.CAB retained original kernels. The original NTOSKRNL SHA-256 84172dbd… was found on disk while the patched image could remain in RAM, explaining why a session continued but its next boot failed. XP comparison corrected an earlier assertion: XP also logged signature rejections/restoration attempts; it ended with its modified kernel and rebuilt SP3.CAB. Neither a repaired Microsoft signature nor a historical trace of every internal source selection was established.

Starting at v18, SP4.CAB was rebuilt and all 158 members checked, replacing only UP/MP. Recovery/update packages and variants were inspected without claiming universal coverage of external installers. The private v18/v19 SFC list tested SHA-256, names, sizes, two WinVerifyTrust callsites, relocations and read failures with modeled APIs, not full native trust providers. Self-digest normalization excluded only the embedded digest and PE checksum. The policy was withdrawn in v20 after the Winlogon control. The latest ISO therefore retains original SFC and corrected kernel sources; all signature messages and future update/restoration paths are not claimed resolved.

## Booting other boards and input

STOP 0x7B/C0000034 indicated an unresolved ARC device path, not an illegal CPU instruction. Loading INTELIDE/PCIIDE/PCIIDEX/ATAPI did not ensure devices were enumerated under PCI. Helper-disk/BOOT.INI variables were removed in a self-boot copy; a fixed configuration then isolated the root-bus binding. System class is `{4D36E97D-E325-11CE-BFC1-08002BE10318}` and Mouse is `{4D36E96F-E325-11CE-BFC1-08002BE10318}`.

{{BINDINGS}}

Disk bindings were added to ControlSet001 and ControlSet002 under Control/CriticalDeviceDatabase; media HIVESYS uses CurrentControlSet and TXTSETUP supplies associations/copy entries. The full v21 190-value plan is preserved in the evidence, alongside the later 12 bus values and 8 serial-mouse values. Selection follows enumerated hardware, not CPU vendor. INTELIDE/PCIIDE manage controllers and ATAPI their channels; they are not mutually exclusive choices. Actual onboard/ISA IDE port conflicts still require coherent hardware configuration.

In the final serial test, the Microsoft instance changed from no Service/ClassGUID to sermouse/Mouclass with problem zero. A visible cursor was distinguished from active 86Box capture; the user confirmed movement/clicks. Remaining classic bus mice are pending: original MSMOUSE.INF explicitly comments that NT5 does not support them; the found busmouse.sys is legacy/non-PnP. It was not blindly installed or declared interchangeable with InPort. Other serial protocols require separate validation.

## 86Box UART: a separate issue

COM1 was captured with LSR=0x61/Data Ready set despite an empty receive FIFO, IRQ4/0x3F8, divisor 96 and LCR=2. SERIAL.SYS read zeroes and looped inside its ISR at IRQL 23. No new #UD appeared in those samples. Exact executable RVAs: serial_read 0x36C560, fifo_read_evt 0x4B4050, serial_timeout_timer 0x36C110, serial_write 0x36CBA0. The callback can set Data Ready with an empty FIFO; the first event of the historical episode was not captured.

`uart-coherence-fix-v1/86box-v5.2-uart-coherence.patch` was prepared for Data Ready coherence, timeout cancellation, reads and circular-buffer occupancy. Original/fixed C functions passed 29765 ASAN/UBSAN checks; timers/PIC were test doubles. The full emulator was not built or replaced. In the later Microsoft serial test UART state was coherent (LSR=0x60, identification 0x4D), and PnP repair allowed movement. This does not invalidate the historical bug or establish that it was eliminated.

## Build, application and reproduction

The actual workflow was: capture fault/bytes; pin source identity/hash; validate candidates/control flow/relocations; expand actual builder selection and guards; generate kernels; run hash-bound suites; package CABs; verify ISO9660/Joliet extraction, El Torito and contents; close the authorized instance before copying; verify the full copy; replace only intended files/ranges; boot; verify resident shim and progress/logs. Repairs preserved catalogs/progress in copies but do not substitute for a clean empty-disk test.

Stage scripts: build_iteration1_iso.py; build_iteration2_iso.py; build_kernel_386.py/build_iteration3_iso.py; build_conditional_lfh_v13.py/build_conditional_lfh_iso_v13.py; prepare_catalog_v15.py/prepare_catalog_v16.py; prepare_boot_animation_v17.py; prepare_user_catalog_v18.py/rebuild_sp4_cab.py/build_sfc_policy_v18.py; prepare_resumed_v18.py/prepare_resumed_v19.py; build_v20_sfc_control_iso.py; build_v21_input_storage.py; prepare_v22_portable_boot.py/prepare_v23_self_boot.py; prepare_v24_pci_inport.py/build_v24_pci_iso.py; stage_v24_bus_binding.py/stage_v24_isa_binding.py/build_v25_bus_iso.py; stage_v24_serial_binding.py/build_v26_serial_iso.py.

Do not run these scripts consecutively against the current installation. Several reject existing outputs; others capture processes or perform offline changes, and some contain historical labels/addresses. Root scripts evolved; version-specific snapshots and hashes take precedence for reproduction. Local dependencies include Python, pefile, Capstone, Keystone, Unicorn, pycdlib, makecab/expand and libhivex/WSL for the cited hive editing. Expensive tests and modifying scripts were not rerun merely to document them.

Tests include differential registers/flags/memory, success/failure, invalid accesses, CPU/SMP/identity/byte guards, bases/relocations, actual #UD entry/IRETD with a supplied frame, COW, CR4, animation and per-driver matrix. Unicorn does not provide an adequate 386 model for inducing all faults as hardware; AC/ID capabilities and frames were explicitly modeled in some tests. Counts across versions overlap and must not be summed as independent validation of the final product.

## Exact metadata and final matrix

{{KERNELS}}

{{MODULES}}

{{ISOS}}

## Open work and acceptance criteria

A repeatable clean v26 installation on an empty disk remains to be documented, including installed/resident kernel and recovery-source checks after Setup/SFC/RunOnce, cold reboot, COM+/MSDTC/WMI/updates and basic applications. A broader board/controller matrix is needed before claiming all boards. A desktop does not ensure every component damaged by an earlier attempt was repaired.

There is no general guarantee for SMP, MMIO/cross-page operands, arbitrary rebased binaries, generated code, uncataloged variants or physical hardware. The preserved 13 contexts and other excluded candidates must be reviewed before expanding coverage. The withdrawn SFC policy is not presented as the current solution. The UART patch needs full compilation/runtime validation if adopted. Classic bus mice and other serial protocols remain pending.

This documentation preserves mistakes, corrections and conflicting results where they occurred. Future changes must start from exact binary/hash identity and new evidence, not a promise that another BSOD is impossible.
'''

F=[
('v2','NTKRNLMP','0xDC69B','0x804DC69B','LOCK XADD','Confirmado / Confirmed'),
('v3','NTDLL','0x8006','0x77F88006','F0 0F B1 51 04 · LOCK CMPXCHG [ECX+4],EDX','Confirmado / Confirmed'),
('v4','AUTOFMT','0x961D','0x0100961D','LOCK CMPXCHG [ECX],EDX','Contexto+binario; código no residente al capturar / Context+binary; code gone at capture'),
('v5','AUTOCHK','0x790A','0x0100790A','LOCK CMPXCHG [ECX],EDX','Confirmado y ejecutado en v6 / Confirmed and executed in v6'),
('v7','KSecDD','0xA013','0xFEF16013','0F B1 11 · CMPXCHG [ECX],EDX','Confirmado / Confirmed'),
('v8','WIN32K','0x73D63','0xA0073D63','F0 0F C1 01 · LOCK XADD [ECX],EAX','Confirmado / Confirmed'),
('v8','NTOSKRNL','0x21668','','0F 20 E0 · MOV EAX,CR4','Fallo secundario diagnóstico / Secondary diagnostic fault'),
('v9','KERNEL32 UP','0xB609','0x7C57B609','0F B1 11 · CMPXCHG [ECX],EDX','Sitio confirmado; vínculo inicial WINSRV parcial / Site confirmed; initial WINSRV link incomplete'),
('v10/v11','NTDLL','0x3B232','0x77FBB232','LOCK CMPXCHG8B [EBP]','Excepción LSASS confirmada / LSASS exception confirmed'),
('v13','SHLWAPI','0x3B2DD','0x70AAB2DD','F0 0F B1 11 · LOCK CMPXCHG [ECX],EDX','Histórico de v13 / Historical v13'),
('v14','ESENT','0x60F4D','0x701D0F4D','F0 0F C1 01 · LOCK XADD [ECX],EAX','Excepción confirmada; nexo seguridad fuerte sin pila completa / Exception confirmed; security link strong, no complete stack'),
('v14','AFD','0x125E6','0xFEBB35E6','F0 0F C1 01 · LOCK XADD [ECX],EAX','BSOD confirmado / Confirmed BSOD'),
('v15','AFD','0x1166D','','F0 0F B1 11 · LOCK CMPXCHG [ECX],EDX','BSOD confirmado / Confirmed BSOD'),
('v17','TxfAux','0xCB45','0x6DE8CB45','F0 0F B1 11 · LOCK CMPXCHG [ECX],EDX','MSDTC/setup confirmado; svchost atribución fuerte / MSDTC/setup confirmed; svchost strong attribution'),
('v17','TxfAux','0xC060','0x6DE8C060','F0 0F B1 11 · LOCK CMPXCHG [ECX],EDX','dllhost/COM+ con Watson / dllhost/COM+ Watson context'),
('v17','update variant','0x7FA41','0x0107FA41','F0 0F B1 0A · LOCK CMPXCHG [EDX],ECX','Hash/contexto confirmado; otras variantes catalogadas / Hash+context confirmed; other variants cataloged'),
('v18','TCPIP','0x45BAD','0xFEE24BAD','F0 0F C1 01 · LOCK XADD [ECX],EAX','Catalogado pero no encontrado en lista antigua / Cataloged, missed by stale module list'),
('v19','Winlogon','','','C000021A / salida-exit 0x80','Causa interna no recuperada; control SFC / Internal fault not recovered; SFC control'),
('v21/v24','Boot device','','','7B / C0000034 / ruta ARC','Enumeración/asociación, no #UD / Enumeration/binding, not #UD')]
B=[('*pnp0a03','PCI','System','v25'),('pci#cc_0601','isapnp','System','v25'),('pci#cc_0602','isapnp','System','v25'),('*pnp0f02 / *pnp0f0d','inport','Mouse','v21'),('*pnp0f01','sermouse','Mouse','v26'),('serial_mouse','sermouse','Mouse','v26'),('PCI IDE IDs / PCI#CC_0101','intelide / pciide','HDC','v21'),('Primary_IDE_Channel / Secondary_IDE_Channel / *PNP0600','atapi','HDC','v21')]

def render_doc(lang):
    es=lang=='ES';doc=ES if es else EN
    history=[]
    for n,tes,ten,pes,pen,refs in H:
        history.append(f'### v{n} — {tes if es else ten}\n\n{pes if es else pen}\n\n'+('Evidencia: ' if es else 'Evidence: ')+evidence(*refs)+'\n')
    kernels='### '+('Hooks y tamaños por kernel' if es else 'Hooks and sizes per kernel')+'\n\n'
    kernels+=table(['v','Kernel','SHA-256 salida / output','Hook #UD RVA','Shim RVA','Bytes shim','Stats RVA','Sitios / sites'],[[k['iteration'],k['name'],k['output_sha256'],hex(k['config']['hook']),hex(k['shim_rva']),k['shim_size'],hex(k['stats_rva']),k['compiled_records']] for k in K])
    kernels+='\n'+('v12/v13 heredan kernel v11; v20–v26 heredan kernel v19. La siguiente tabla desglosa los controles del kernel v19, aún vigente en v26.' if es else 'v12/v13 inherit kernel v11; v20–v26 inherit kernel v19. The following table expands the v19 kernel controls still used by v26.')+'\n\n'
    controls=[]
    for k in K:
        if k['iteration']!=19:continue
        cfg=k['config']
        for field in ('gate','hook','fallback','fallthrough','ret','pf'):controls.append([k['name'],field,hex(cfg[field]),cfg['original'] if field=='hook' else ''])
        for field in ('cow_wrapper_rva','cow_native_mm_rva','cow_pf_call_rva','relocation_rva'):controls.append([k['name'],field,hex(k[field]),k.get('cow_original_call','') if field=='cow_pf_call_rva' else ''])
        for p in k.get('diagnostic_cr4_patches',[]):controls.append([k['name'],'CR4 '+p['role'],hex(p['site_rva']),p['original_bytes']+' → thunk '+hex(p['thunk_rva'])+' '+p['thunk_bytes']])
        p=k.get('boot_animation_patch',{});controls.append([k['name'],'Animation CALL',hex(p['call_rva']),p['original_call']+' → '+p['patched_call']+'; thunk '+hex(p['thunk_rva'])+' '+p['thunk_bytes']])
    kernels+=table(['Kernel','Control','RVA','Bytes / detalle-detail'],controls)
    direct=load('direct-patches.json')
    kernels+='### '+('Modificaciones directas relevantes' if es else 'Relevant direct modifications')+'\n\n'
    kernels+=table(['v','Módulo / module','Tipo / type','RVA','Offset archivo / file','Antes / before','Después / after'],[[x['iteration'],x['module'],x['role'],x['rva'],x['source_file_offset'],x['before'],x['after']] for x in direct if x['iteration'] in (1,2,13,18,19) and (x['module'] not in ('ntoskrnl.exe','ntkrnlmp.exe') or x['iteration'] in (2,19))])
    kernels+=('Las llamadas de SFC RVA 0x9713/0x9783 y la política añadida solo corresponden al ensayo v18/v19: se retiraron en v20. LSASRV mantiene longitud 513808 y SHA-256 3ed3daa112dc19515c65d978bdc73b07340662a1dd0564ec8de9916006da10e6. Los cambios PE del kernel convierten/amplían la sección previa a .reloc en .386fix residente, desplazan .reloc, conservan sus bytes y actualizan tamaños/directorio/checksum. El constructor comprueba que el código generado no contenga los opcodes incompatibles que emula.' if es else 'SFC calls at RVA 0x9713/0x9783 and the added policy belong only to the v18/v19 experiment; v20 withdrew them. LSASRV retains length 513808 and SHA-256 3ed3daa112dc19515c65d978bdc73b07340662a1dd0564ec8de9916006da10e6. Kernel PE changes convert/extend the section before .reloc into resident .386fix, move .reloc while preserving its bytes, and update sizes/directory/checksum. The builder checks that generated code does not contain the incompatible opcodes it emulates.')+'\n\n'
    modules='### '+('Módulos admitidos por el kernel v19 heredado por v26' if es else 'Modules admitted by the v19 kernel inherited by v26')+'\n\n'
    modules+=('Son 70 identidades, contando UP/MP y variantes por hash; no 70 archivos modificados directamente. Los RVA individuales están en el catálogo común.' if es else 'There are 70 identities including UP/MP and hash-distinct variants, not 70 directly modified files. Individual RVAs are in the common site catalog.')+'\n\n'
    modules+=table(['Módulo / module','Dominio / domain','SHA-256 fuente / source','Sitios / sites','Operaciones / operations'],[[m['module'],m['domain'],m['source_sha256'],m['sites'],', '.join(f'{op}:{n}' for op,n in m['operations'].items())] for m in MOD])
    isos='### '+('Identidad de los medios y variantes' if es else 'Media and variant identity')+'\n\n'
    isos+=table(['v','Tipo / type','Bytes','SHA-256 ISO','Informe / report'],[[x['iteration'],x['artifact_type'],x['bytes'],x['sha256'],evidence(x['source_report'])] for x in ISO])
    isos+=('Los hashes son los registrados en los manifiestos históricos. No se reconstruyó ni se releyó cada ISO antigua; algunas ya se retiraron. v26 mide 612364288 bytes frente a 594280448 de la fuente: la diferencia final no debe atribuirse solo al número de instrucciones; incluye secciones/reservas, CAB, fuentes de recuperación y metadatos.' if es else 'Hashes come from historical build manifests. Every old ISO was not rebuilt or rehashed; some were retired. v26 is 612364288 bytes versus 594280448 for the source. The final difference is not solely instruction count: sections/reserves, CABs, recovery sources and metadata contribute.')+'\n'
    doc=doc.replace('{{HISTORY}}','\n'.join(history)).replace('{{FAULTS}}',table(['Versión / version','Módulo / module','RVA','VA observada / observed','Bytes / instrucción-instruction','Certeza / confidence'],F)).replace('{{BINDINGS}}',table(['ID','Servicio / service','Clase / class','v'],B)).replace('{{KERNELS}}',kernels).replace('{{MODULES}}',modules).replace('{{ISOS}}',isos)
    (O/f'Windows-2000-386-History-{lang}.md').write_text(doc,encoding='utf-8')
    return doc

docs={lang:render_doc(lang) for lang in ('ES','EN')}
rows=list(csv.DictReader((O/'sites-unique.csv').open(encoding='utf-8-sig',newline='')))
catalog='# Catálogo de sitios / Site catalog\n\n4613 sitios distintos históricos por identidad de módulo+hash+RVA+bytes+dominio. No son 4613 archivos modificados ni fallos observados. / 4613 distinct historical sites by module identity+hash+RVA+bytes+domain. They are not 4613 changed files or observed failures.\n\nLos offsets de archivo se verificaron contra SHA-256 y bytes exactos de las fuentes. Para los kernels se muestra el hash original; los hashes de cada salida están en kernel-metadata.json. La cobertura puede cambiar o excluir variantes posteriormente. / File offsets were verified against exact source SHA-256 and instruction bytes. Kernel rows identify the original source; output hashes are in kernel-metadata.json. Coverage can change or exclude variants later.\n\n'
for key,group in __import__('itertools').groupby(rows,key=lambda r:(r['module'],r['module_source_sha256'],r['domain'])):
    group=list(group);name,sha,domain=key
    catalog+=f'## {name} — {domain}\n\nSHA-256: `{sha}`\n\n'
    catalog+=table(['RVA','Offset archivo / file','Bytes','Instrucción / instruction','Manifiestos / manifests','Kernels'],[[r['rva'],r['file_offset'],r['bytes'],r['instruction'],r['iterations'],r['handler_kernels']] for r in group])
(O/'CATALOGUE-SITES.md').write_text(catalog,encoding='utf-8')

# Standalone reader: no CDNs, no tracking, no network calls.
reader=r'''<!doctype html><html lang="es"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Windows 2000 386 · v1–v26</title><style>
:root{font:16px/1.65 system-ui,sans-serif;color:#18282e;background:#f4f5f0}body{margin:0}header{position:sticky;top:0;background:#142e35;color:white;padding:14px 4vw;z-index:2;display:flex;flex-wrap:wrap;align-items:center;gap:12px}header strong{margin-right:auto}button,select,input{font:inherit;padding:8px 12px;border-radius:5px;border:1px solid #b4c3c3}button{cursor:pointer;background:white;color:#153c45}main{max-width:1200px;margin:35px auto;padding:0 28px 70px}h1{line-height:1.2;font-size:2.2rem}h2{border-bottom:2px solid #bdcdc4;margin-top:2.5em;padding-bottom:.3em}h3{margin-top:2em}a{color:#086679}code{background:#e3e9e5;padding:1px 4px;border-radius:3px;font-size:.88em;overflow-wrap:anywhere}pre{white-space:pre-wrap;background:#e5ece8;padding:16px}table{border-collapse:collapse;width:100%;font-size:13px;line-height:1.5}td,th{padding:9px;text-align:left;border-bottom:1px solid #c8d4cf;overflow-wrap:anywhere;max-width:290px;vertical-align:top}th{background:#e2ebe5}.tablewrap{overflow:auto;margin:20px 0}.filters{display:flex;flex-wrap:wrap;gap:10px;margin:20px 0}input{flex:1;min-width:240px}.note{color:#527074;font-size:14px}#sitepanel{display:none}details{margin:20px 0}summary{cursor:pointer;font-weight:bold}nav a{margin-right:15px}#sitestable td:nth-child(4){font-family:monospace} @media print{header,.filters{display:none}main{max-width:none;margin:0;padding:0}h2{break-after:avoid}tr{break-inside:avoid}}
</style><header><strong>Windows 2000 / 386 · v1–v26</strong><button id="es">Español</button><button id="en">English</button><button id="cat">Catálogo / Catalog</button></header><main><div id="document"></div><section id="sitepanel"><h1>Catálogo / Site catalog</h1><p>4613 identidades de sitio históricas. Cobertura compilada, no fallos ni parches directos de todos los módulos. / 4613 historical site identities. Compiled coverage, not failures or direct patches to every module.</p><div class="filters"><input id="query" placeholder="Módulo, RVA, offset, bytes, instrucción, hash…"><select id="domain"><option value="">Todos / All domains</option><option>kernel</option><option>driver</option><option>user</option></select><select id="version"><option value="">Todas / All manifest versions</option></select></div><p id="count" class="note"></p><p class="note">Se muestran hasta 250 filas; afina el filtro o descarga <a href="sites-unique.csv">CSV completo / full CSV</a>.</p><div class="tablewrap"><table id="sitestable"><thead><tr><th>Módulo / Module</th><th>RVA</th><th>File offset</th><th>Bytes · Instruction</th><th>v manifests</th><th>Source SHA-256</th></tr></thead><tbody></tbody></table></div></section><hr><nav><a href="Windows-2000-386-History-ES.md">Markdown ES</a><a href="Windows-2000-386-History-EN.md">Markdown EN</a><a href="source-evidence.zip">Evidencias / Evidence</a><a href="source-index.json">Índice / Index</a></nav></main><script>
const docs=__DOCS__,sites=__SITES__;
const esc=s=>String(s).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;');
function inline(s){let t=esc(s);t=t.replace(/`([^`]+)`/g,'<code>$1</code>');t=t.replace(/\[([^\]]+)\]\(([^)]+)\)/g,'<a href="$2">$1</a>');return t;}
function md(s){let out='',para=[],table=[],code=null;const flush=()=>{if(para.length){out+='<p>'+inline(para.join(' '))+'</p>';para=[]}if(table.length){out+='<div class="tablewrap"><table>';table.forEach((r,i)=>{if(i===1)return;out+='<tr>'+r.slice(1,-1).split(/(?<!\\)\|/).map(x=>'<'+(i===0?'th':'td')+'>'+inline(x.trim().replaceAll('\\|','|'))+'</'+(i===0?'th':'td')+'>').join('')+'</tr>'});out+='</table></div>';table=[]}};
for(const l of s.split('\n')){if(l.startsWith('```')){flush();if(code===null)code=[];else{out+='<pre>'+esc(code.join('\n'))+'</pre>';code=null}continue}if(code!==null){code.push(l);continue}if(/^\|/.test(l)){if(para.length)flush();table.push(l);continue}if(table.length)flush();const h=l.match(/^(#{1,6}) (.*)/);if(h){flush();out+='<h'+h[1].length+'>'+inline(h[2])+'</h'+h[1].length+'>'}else if(!l.trim())flush();else if(l.startsWith('- ')){flush();out+='<p>• '+inline(l.slice(2))+'</p>'}else para.push(l)}flush();return out;}
function show(lang){document.documentElement.lang=lang.toLowerCase();document.querySelector('#document').style.display='block';document.querySelector('#sitepanel').style.display='none';document.querySelector('#document').innerHTML=md(docs[lang]);window.scrollTo(0,0)}
function filter(){const q=document.querySelector('#query').value.toLowerCase().trim(),d=document.querySelector('#domain').value,v=document.querySelector('#version').value;const a=sites.filter(r=>(!d||r.domain===d)&&(!v||r.iterations.split(',').includes(v))&&(!q||Object.values(r).join(' ').toLowerCase().includes(q)));document.querySelector('#count').textContent=a.length+' coincidencias / matches';document.querySelector('#sitestable tbody').innerHTML=a.slice(0,250).map(r=>'<tr><td>'+esc(r.module)+'<br><small>'+esc(r.domain)+'</small></td><td>'+esc(r.rva)+'</td><td>'+esc(r.file_offset)+'</td><td>'+esc(r.bytes)+'<br>'+esc(r.instruction)+'</td><td>'+esc(r.iterations)+'</td><td>'+esc(r.module_source_sha256)+'</td></tr>').join('')}
for(let i=3;i<=19;i++){if(i===12||i===13)continue;document.querySelector('#version').add(new Option('v'+i,String(i)))}document.querySelector('#es').onclick=()=>show('ES');document.querySelector('#en').onclick=()=>show('EN');document.querySelector('#cat').onclick=()=>{document.querySelector('#document').style.display='none';document.querySelector('#sitepanel').style.display='block';filter();window.scrollTo(0,0)};for(const id of ['query','domain','version'])document.getElementById(id).addEventListener('input',filter);show('ES');
</script></html>'''
reader=reader.replace('__DOCS__',json.dumps(docs,ensure_ascii=False).replace('</','<\\/')).replace('__SITES__',json.dumps(rows,ensure_ascii=False).replace('</','<\\/'))
(O/'index.html').write_text(reader,encoding='utf-8')
readme=f'''# Windows 2000 / 386 v1–v26 · Documentación / Documentation

Abra `index.html` para leer ambos idiomas y buscar el catálogo sin conexión. / Open `index.html` to read both languages and search the catalog offline.

Español: Windows-2000-386-History-ES.md. English: Windows-2000-386-History-EN.md.

Colección / Collection: {M['historical_compiled_records']} registros históricos / historical records; {M['unique_sites_by_module_hash_rva_bytes_domain']} sitios únicos / unique sites; {M['manifest_files']} manifiestos / manifests; {M['source_files_archived']} fuentes / source files.

`source-evidence.zip` contiene código/textos/manifiestos seleccionados, normalizados a UTF-8 y redactados. `source-index.json` distingue sus hashes originales de los archivados. Las rutas relativas de los informes en la narrativa apuntan al proyecto local original; fuera del proyecto, consulte la misma ruta dentro del ZIP de evidencia. / The evidence ZIP contains selected code/text/manifests, UTF-8 normalized and redacted. The index distinguishes original and archived hashes. Narrative report links point to the original local project; outside it, consult the same path in the evidence ZIP.

No incluye ISOs/discos/RAM/binarios comerciales. No es un kit de construcción autónomo. No se ejecutó ni modificó la VM. / No ISOs/disks/RAM/commercial binaries are included. This is not a standalone build kit. The VM was not run or modified.

v12/v13 heredan kernel v11; v20–v26 heredan kernel v19; v22/v23 reutilizan ISO v21. / v12/v13 inherit kernel v11; v20–v26 inherit kernel v19; v22/v23 reuse ISO v21.
'''
(O/'README.md').write_text(readme,encoding='utf-8')
print(json.dumps({'documents':{lang:len(doc.split()) for lang,doc in docs.items()},'catalog_rows':len(rows),'html_bytes':len(reader.encode('utf-8'))},indent=2))
