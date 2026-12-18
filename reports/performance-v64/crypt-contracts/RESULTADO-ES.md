# Windows 2000 Performance v64: contratos de CRYPT32 y módulos similares

Estado: investigación de solo lectura terminada para este lote. Cero DLL integradas, cero bytes certificados, asignados o reutilizados. Strict, la ISO v43 y el checkpoint funcional no se modificaron. Los hashes completos de la ISO y del checkpoint vuelven a coincidir; véase `verification.json`.

## Contratos de CRYPT32

Imagen exacta: SHA-256 `a2c3201f1d6a04ef3e7ad39935c236d84fdd0e27b3aa71fa68224efdd6e1c6e8`. Ventana RVA `0xD56A`, retorno común `0xD570`. KERNEL32 activo: `a910aad800e041dd4f25f5838db57de674b4ef449eac79c1b513fe28a0a50ce6`.

```asm
; Original, 6 bytes: 8D 46 0C 50 FF D7
lea eax,[esi+0Ch]
push eax
call edi
; Propuesta, 6 bytes: 8D 4E 0C F0 FF 01
lea ecx,[esi+0Ch]
lock inc dword ptr [ecx]
; Continuación conservada
mov eax,[esi+14h]
test byte ptr [eax+0Ch],4
```

Se mantienen el tamaño total, la dirección de la continuación y las rutas posteriores, sin NOP ni saltos añadidos. No se mantienen las fronteras internas ni la traza TF/#DB original; ese cambio está admitido en Performance. El funcionamiento de la depuración del código modificado sigue pendiente de pruebas.

- El modelo Z3 de memoria byte a byte incluye los ocho bytes escritos por PUSH y CALL, alias parciales y desbordamiento de direcciones de 32 bits. Cinco consultas UNSAT demuestran igualdad bajo sus precondiciones; tres consultas SAT conservan los contraejemplos de alias del contador, del campo leído y del byte probado con esas sombras de pila.
- Se comparan los ocho registros completos y las cinco banderas definidas por TEST. AF queda indefinida tras TEST. Los bits de control no se alteran mediante CLI, POPFD ni cambios de privilegio en la alternativa.
- 2.048 comparaciones CPL3 de los bytes reales, con ambas ramas de la función, límites aritméticos, valores aleatorios reproducibles y DF/flags de entrada variados: PASS. Se comparan registros, banderas definidas y eventos de datos fuera de la pila.
- Dos fallos de lectura congelados coinciden en dirección, anchura e instrucción; EAX puede diferir, y CF difiere en un caso. Dos reparaciones transparentes fuera del hook y reintentos de la MOV común convergen sin repetir el incremento.
- Estas pruebas usan Unicorn, donde el XADD original se ejecuta directamente. No prueban el manejador #UD del Am386, sus costes, Windows SEH/COW, concurrencia, APC ni recuperación real de fallos del sistema operativo.

La diferencia temporal de EAX/CF no implica por sí sola rechazar Performance: los reintentos transparentes probados convergen. Falta cerrar que los manejadores y observadores alcanzables no consumen esas diferencias de forma funcional.

### Entradas, origen del objeto y observadores

CFG recuperado desde 250 raíces PE/exportadas: 87,059 instrucciones, sin solapamientos ni presupuesto pendiente. Se confirman doce llamadas directas al auxiliar RVA `0xD55C`. No aparecen entradas directas recuperadas, punteros absolutos ni referencias reubicadas al interior de la ventana. Esto no cierra los saltos indirectos: quedan 24 transferencias indirectas inventariadas, incluidos saltos por IAT y tablas de saltos.

Las tres exportaciones CertDuplicateCertificateContext, CertDuplicateCRLContext y CertDuplicateCTLContext comparten RVA `0xFF14`. Esa envoltura recibe un puntero público, resta `0x30` y llama al auxiliar. Por tanto, enumerar sus doce llamadas internas no demuestra que todos los objetos provengan de una asignación validada ni que estén separados de toda pila relevante. Se identificó una ruta de asignación en `0x16F77 -> 0x4B90`, sin atribuirle dominancia sobre todos los consumidores.

La documentación de Microsoft describe la duplicación como incremento del contador y retorno del mismo contexto; se usa como orientación semántica, no como prueba del diseño privado del heap de Windows 2000. La disponibilidad en esta compilación se confirma mediante sus exportaciones reales. Fuentes: [CertDuplicateCertificateContext](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certduplicatecertificatecontext), [operaciones con certificados](https://learn.microsoft.com/en-us/windows/win32/seccrypto/operations-with-certificates).

Quedan abiertos: propiedad y vida de todos los objetos; exclusión de alias con las sombras retiradas; permisos/COW y páginas de guarda de la pila; entradas indirectas; consumidores personalizados de contextos; observadores concurrentes del código o de la pila; pruebas reales de reparación/reanudación y medición Ring 3. No se interpreta un contraejemplo arquitectónico como prueba de que ese estado sea alcanzable en una carga válida.

## Contratos similares en otros módulos del sistema

Barrido de 488 sitios observados de 42 módulos extraídos del sistema activo. Cincuenta sitios de dieciséis módulos superan el criterio sintáctico acotado de redefinición de EAX y CF antes de uso. Se generan alternativas para 36 sitios de doce módulos; catorce quedan diferidos por codificación o resolución de llamada, sin declararlos inviables.

Las 98 parejas de codificaciones únicas tienen pruebas Z3 de preparación del puntero, dirección/anchura del RMW, ECX y registros preservados: 227 alternativas vinculadas a SHA-256 y RVA. Incluyen MOV a ECX, LEA, SIB sin índice y desplazamientos explícitos de cero. Cada preferencia de tamaño es independiente del coste: todavía no hay medidas de ciclos para estas variantes.

| Módulo | Sitios con alternativa de tamaño exacto y reubicación simulada |
|---|---:|
| advapi32.dll | 3 |
| browseui.dll | 1 |
| crypt32.dll | 3 |
| lsasrv.dll | 3 |
| msgina.dll | 2 |
| ole32.dll | 8 |
| rpcrt4.dll | 10 |
| shdocvw.dll | 1 |
| shell32.dll | 2 |
| shlwapi.dll | 1 |
| srvsvc.dll | 1 |
| wmicore.dll | 1 |

No se traslada el certificado de CRYPT32 a esos módulos. Las pruebas de vivacidad son locales y condicionadas a sus entradas; la propiedad de objetos, memoria, excepciones, ABI, observadores y concurrencia se mantienen como obligaciones independientes. Los módulos son los asociados a la captura congelada, no todo el corpus instalado.

### Reubicaciones y controles negativos

Las 36 propuestas exactas conservan sus direcciones posteriores. Para 35 se identifica una entrada HIGHLOW del operando absoluto del CALL [IAT] eliminado: hay que convertirla en relleno IMAGE_REL_BASED_ABSOLUTE, manteniendo el bloque de reubicación. Se simularon 108 cargas: dirección preferida, `0x50000000` y `0x10000000`. No hubo diferencias de imagen fuera de la ventana y de la entrada de reubicación autorizadas. Los 35 controles negativos que conservan HIGHLOW corrompen la alternativa al reubicar, tal como debe detectar la regresión. No se escribieron DLL experimentales.

### Prioridad observada

Las siguientes cifras son entregas #UD de una captura, agrupadas mediante las correspondencias de módulos del estado congelado. No equivalen a llamadas completadas, no certifican generaciones históricas y no permiten calcular ciclos ahorrados sin medir el camino completo.

| Módulo | RVA de la propuesta | Entregas #UD asociadas | Bytes |
|---|---:|---:|---:|
| crypt32.dll | `0xD56A` | 4695 | 6 -> 6 |
| rpcrt4.dll | `0x18527` | 1209 | 10 -> 10 |
| rpcrt4.dll | `0xD299` | 1044 | 7 -> 7 |
| advapi32.dll | `0x18CAD` | 484 | 7 -> 7 |
| rpcrt4.dll | `0x1D8FB` | 155 | 10 -> 10 |
| advapi32.dll | `0x11EDF` | 66 | 7 -> 7 |
| ole32.dll | `0x6ECAE` | 52 | 7 -> 7 |
| ole32.dll | `0x6D547` | 51 | 7 -> 7 |
| crypt32.dll | `0x15A6D` | 39 | 7 -> 7 |
| ole32.dll | `0x6ED4C` | 34 | 7 -> 7 |
| ole32.dll | `0x17B11` | 31 | 10 -> 10 |
| wmicore.dll | `0x3BDA` | 31 | 10 -> 10 |

Se retienen los rechazos por resultado vivo: CRYPT32 retorno `0x9438` y RPCRT4 retorno `0xC2C4` prueban EAX inmediatamente. No se reemplaza una operación que devuelve un valor linealizado por INC/DEC seguido de una lectura independiente.

## Validación y reproducción

26 regresiones: PASS. Se reproducen las consultas Z3 por contenido y SHA-256, los alias SAT, las entradas públicas, la vivacidad parcial de EAX, el uso prematuro de CF, la dirección efectiva de los RMW, las reubicaciones y sus controles negativos. Se mantienen separadas las pruebas de componente y las del sistema operativo.

Desde la raíz del proyecto y con sus dependencias locales ya instaladas:

```powershell
python crypt_byte_contract_perf_v64.py
python crypt_reference_contract_perf_v64.py
python interlocked_contract_scan_perf_v64.py
python interlocked_encoding_proofs_perf_v64.py
python interlocked_relocation_contract_perf_v64.py
python test_crypt_component_perf_v64.py
python -m unittest test_crypt_contracts_perf_v64 test_perf_v64 -v
```

Los escáneres consumen las imágenes y `callers/result.json` de la captura v64 existente; no arrancan Windows ni regeneran discos o ISO. El lector inicial de llamadas y su captura se conservan como evidencias previas. Las fuentes de este lote están copiadas en `sources/`; los resultados iniciales r1 se conservan. Las consultas están en `proofs/`, con hashes dentro de los JSON.

La guía existente `documentation/maintenance-20261205-v62-cleanup/REGENERACION-Y-LIMPIEZA.md` sigue siendo el procedimiento para recuperar medios anteriores. Este lote no crea medios y no sustituye esa guía ni sus manifiestos CAS.

## Próximas obligaciones antes de integrar

1. Vincular los orígenes del objeto y sus vidas a las entradas públicas e internas, y demostrar la no interferencia de las sombras de pila en todos los caminos admitidos.
2. Resolver o acotar las entradas indirectas y los observadores de código/pila. Registrar expresamente los cambios de fronteras de instrucción aceptados por Performance.
3. Validar #UD original frente a LOCK nativo en pruebas privadas de 86Box: permisos, COW, páginas de guarda, fallos, reanudación, concurrencia y depuración del código modificado.
4. Medir el camino completo en Ring 3, con A/A y orden balanceado, antes de atribuir ahorro de ciclos. No importar las cifras CPL0 de los auxiliares XCHG.
5. Integrar únicamente en una copia independiente cuando se cierren los contratos correspondientes; después, A/B de componentes y estabilidad Windows.
