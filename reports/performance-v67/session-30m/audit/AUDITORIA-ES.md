# Windows 2000 Performance v67 · auditoría de instrucciones del 12 de diciembre

## Decisiones para el laboratorio

**El código de disco no basta para elegir un candidato.** En las seis capturas del Am386 DX-40 de 86Box 5.2, NtReadFile en RVA AAB4B ya usa una ruta rápida de intercambio. La ventana original de cinco bytes contiene CMPXCHG y JNE. En RAM figura E9 90 C8 29 00 hacia RVA 3473E0. Sus 287 bytes coinciden con el helper v41 de intercambio incondicional. En los perfiles históricos v64 se observaron 1.260 entradas en cada uno y cero entregas #UD allí. Una comparación de coste pertinente incluiría el helper existente, su ruta alternativa y los fallos recuperables. La hipótesis de sustituir siempre un CAS emulado sobreestima el beneficio.

En cambio, el XADD del kernel en RVA 53DCD aparece con los seis bytes originales 0F C1 01 40 8B CE en las seis capturas. Es la única ventana seleccionada con el original visible. Históricamente tuvo 10.544 entradas al helper en cada perfil y 44.946 o 44.460 entregas de vector 6 en la misma dirección. Las capturas confirman el estado resultante. El instante y la causa de cada transición siguen fuera de estas instantáneas. Este sitio y la familia INVLPG justifican estudiar coste acumulado. Cualquier modificación exige cerrar recuperación, memoria, concurrencia y depuración.

## Cobertura estática

Se examinaron los seis PE originales de expanded. Desde sus puntos de entrada y exportaciones, el recorrido sigue destinos directos, retornos de llamadas y ambos lados de decisiones. Se decodificaron 614.210 inicios de instrucción. El recorrido no resuelve llamadas indirectas, cambios de modo, excepciones, entradas internas ni la factibilidad de todas las ramas.

| Imagen | Firmas 0F | Con ruta CFG | Filas del manifiesto | Posiciones 0F del manifiesto |
|---|---:|---:|---:|---:|
| NTOSKRNL | 854 | 358 | 542 | 542 |
| KERNEL32 | 32 | 5 | 10 | 5 |
| NTDLL | 144 | 73 | 99 | 99 |
| HAL | 24 | 6 | 0 | 0 |
| WIN32K | 354 | 13 | 48 | 48 |
| AUTOCHK | 48 | 14 | 25 | 25 |
| Total | 1.456 | 469 | 724 | 719 |

La búsqueda detecta firmas decodificables desde 0F en los datos crudos que caben en cada sección virtual. De las 469 posiciones con ruta por el CFG, hay 299 XADD, 105 CMPXCHG, 35 INVLPG, ocho CMPXCHG8B y seis BSWAP. Las otras 16 son siete CPUID, tres WBINVD, dos RDMSR, dos WRMSR, un RDTSC y un SYSEXIT. El catálogo también sondea CMOVcc, INVD, RDPMC, SYSENTER y UD2. No cubre toda la ISA posterior al 386 ni todos los prefijos, código generado, otros módulos o rutas en modo de 16 bits.

**Colisiones.** Hay 208 firmas cuyo primer byte pertenece a una instrucción del CFG, entre ellas 142 inmediatos, 42 ModR/M, 21 desplazamientos y tres interiores adicionales. Otros 171 comienzos caen en directorios PE, 15 en otras secciones sin marca ejecutable y 18 solapan HIGHLOW. Entre estos últimos está el aparente BSWAP de AUTOCHK en RVA 2134. Estas categorías se excluyen como evidencia positiva. Una entrada alternativa solapada requeriría otro testigo.

**Segunda lectura.** De 575 firmas sin raíz directa, el barrido lineal de sección sitúa 295 dentro de otra instrucción y 280 alineadas. Entre las 295 figuran los once aparentes XADD de la HAL, que empiezan en inmediatos. De las 280, 271 figuran en el catálogo. Las nueve restantes son dos CX8 del kernel, dos WBINVD y un RDTSC del kernel, además de un CPUID y tres RDTSC de la HAL. La alineación lineal constituye sólo una pista. Las 719 posiciones del manifiesto en estos seis módulos se reparten en 448 con ruta CFG y 271 sólo alineadas en esa comparación.

## RAM e imágenes

Se usaron run13 cp1–4, run21 cp3 y run22 cp4. Cada archivo gzip y sus 32 MiB expandidos coinciden con los SHA-256 de su checkpoint. La última captura es evidencia parcial de una ejecución interrumpida. No certifica su final. Se usó la traducción por CR3 de cada captura. Las páginas ausentes permanecen desconocidas.

* Los 542 sitios de catálogo del kernel coinciden byte a byte en SP4 original, v41, NTOSKRNL instalado y V66KRNL. En la línea directa hay 498 sitios en 497 ventanas. Los otros 44 son INVLPG.
* Los 497 helpers completos coinciden en las seis capturas. Los 2.166.784 bytes de .386fix coinciden con la imagen activa tras contabilizar exclusivamente 497 marcas de selección de 00 a 01 desde RVA 34A440. Una marca activa no demuestra que el salto siga presente. Se comprobó el destino del salto y cada una de las 2.363 ventanas visibles con salto, incluidos los bytes restantes.
* **78 instrucciones intactas detrás de un salto.** En 105 ventanas el cambio ocupa menos que el bloque. En 78 visibles se conservan los bytes de la operación post-386 tras el salto incondicional, con 429 observaciones entre las seis capturas. En 23 de estas ventanas hay entradas al helper en los perfiles históricos. Por ejemplo, InterlockedDecrement (64244) conserva 0F C1 01 en 64249 y visita el helper 73.190/72.126 veces. InterlockedIncrement (64238) conserva la misma firma en 6423D y visita el helper 57.756/56.707 veces. El flujo desde la entrada salta sobre esas firmas. Los bytes residuales no certifican ejecución desde otra entrada ni espacio reutilizable.
* En la unión de capturas se ve el salto en 416 ventanas, el original en una y ninguna página utilizable en 80. Ocho de los 44 INVLPG tampoco son visibles. Entre esas 80 ventanas, 13 sí tuvieron entradas históricas. El INVLPG de INIT en 156F49 no está visible en ninguna captura, pero tuvo 287 entregas en cada perfil. Una auditoría de escritorio aislada perdería esa actividad.
* Cinco CX8 del kernel con ruta en la imagen original conservan las instrucciones en RAM. Sus entradas en 64170, 64194, 641B8, 6425C y 642E8 saltan respectivamente a 641DC, 641F0, 64200, 64278 y 642B4 en las seis capturas. Se comprobaron los bytes y todas las ramas normales de los destinos hasta RET, sin CX8. Esto cubre esas entradas y no todas las entradas internas. Las posiciones 53861 y 6908C quedan abiertas. Los tres CX8 de NTDLL conservan los bytes originales donde están visibles.
* En HAL RVA 1083 el CPUID original aparece sustituido por 8B C9 en las seis capturas. Esta observación no determina qué componente hizo la selección.
* Las diez entradas de KERNEL32 son cinco ubicaciones LOCK y sus cinco alias +1. El archivo instalado lleva 90 delante del 0F en las cinco. Las tres capturas con encabezado cotejable lo confirman. Las entregas v64 se sitúan en +1, con cero en su predecesor. Los dos XADD en B5CA y B5DE registran 31.500/30.959 y 32.469/31.852 entregas.
* En NTDLL se pudieron vincular cuatro encabezados. La DLL instalada coincide por SHA-256 con la de v34. Se encontraron 13 diferencias de instrucción respecto al disco en el conjunto de capturas. Todas encajan en ventanas completas del selector v34. En run22 cp4 son visibles sus 12 ventanas, diez transformaciones de incremento o decremento y dos funciones BSWAP. En otras tres capturas se verificó una ventana por captura y las otras once quedaron sin página. Los 12 indicadores eran 01, modo 3, estado 1 y código de resultado 0. No se confunde la sustitución de la función completa con ejecutar instrucciones aisladas desde el interior de su salto.
* Para módulos del kernel se verificó la lista cargada y sus enlaces. Para código de usuario se exigió presencia de la cabecera en la base preferida y coincidencia de firma, e_lfanew, sello, tamaño de imagen y checksum. Una cabecera o un prefijo no son una prueba de identidad histórica completa de todos los procesos.

## Frecuencia y alcance

La tabla kernel-sites.csv separa inicios reales, ventanas, direcciones de helpers, prefijos de salto visibles y entregas. Los dos perfiles de Windows v64 contienen 165.794 y 163.402 entregas de vector 6. Se comprobó su balance, los registros de contexto y la igualdad entre entradas al salto y al helper.

| Familia kernel | Catálogo | CFG | Perfil con actividad | Actividad sin raíz directa | Sin ambas evidencias |
|---|---:|---:|---:|---:|---:|
| XADD | 369 | 218 | 138 | 40 | 111 |
| CMPXCHG | 126 | 87 | 38 | 7 | 32 |
| BSWAP | 3 | 3 | 0 | 0 | 0 |
| INVLPG | 44 | 35 | 15 | 3 | 6 |
| Total | 542 | 343 | 191 | 50 | 149 |

Se identificaron 176 ventanas con entradas a helper y 16 sitios con #UD del catálogo, con un sitio común. El perfil aporta 50 sitios al alcance visible sobre el CFG y eleva la unión a 393 de 542. La entrada al helper no garantiza que se completase su operación. No se suman entregas y entradas como llamadas independientes. Hay una ventana de dos sitios, sin visitas medidas.

| RVA de ventana | Entradas v64 A | Entradas v64 B |
|---|---:|---:|
| 4E8E9 | 337.885 | 329.997 |
| 8EB47 | 177.104 | 172.625 |
| 64250 | 176.131 | 176.131 |
| 8EACE | 174.231 | 169.792 |
| 4E75C | 114.099 | 111.887 |

Los perfiles son históricos. La atribución de un PC y una firma a un proceso concreto no resuelve su generación ni todos los cambios de mapeo. La frecuencia de v67 se comprobó además en la referencia run13 mediante los contadores agregados de la imagen ligada a v41. Se validaron la posición, el formato y el número de incrementos para cada familia. El balance es exacto en las seis capturas. El manifiesto v19 indicaría erróneamente doce palabras en cero en run13 cp1. Se verificó que su RVA no corresponde al incremento del contador activo. Dos controles adicionales detectaron el cambio de un bit de una marca y de un helper en una copia temporal en memoria del analizador.

| Contador de la ruta #UD | run13 cp1→2 | run13 cp3→4 |
|---|---:|---:|
| XADD | 48.515 | 35.309 |
| CMPXCHG | 2.248 | 1.936 |
| INVLPG | 31.908 | 5.930 |
| BSWAP | 100 | 100 |
| CMPXCHG8B | 0 | 0 |
| Retorno a ruta nativa | 1 | 1 |
| Fallo de página nativo | 9 | 8 |
| Total | 82.781 | 43.284 |

Son diferencias dentro de cada arranque. Incluyen kernel, controladores y modo usuario, con cargas y cantidades de trabajo distintas. No son tasas, ciclos ni llamadas completadas. Un cero de CX8 no prueba ausencia universal. Esta auditoría aporta priorización y controles de identidad, sin integración, ahorro de bytes ni ciclos certificados.

## Reproducción

Desde la raíz del proyecto, ejecutar con python -B, en este orden, los scripts de reports/performance-v67/session-30m/audit.

1. audit_ram.py genera ram.json con las seis lecturas y los dos perfiles.
2. audit_cfg.py genera cfg.json con los seis índices de firmas y sus propietarios.
3. validate_sites.py genera validation.json con destinos, cabeceras y comparación exacta de .386fix.
4. crosscheck.py genera crosscheck.json con ventanas v34, alias y clasificación lineal secundaria.
5. reconcile.py genera kernel-sites.csv y reconcile.json con el cruce de evidencias y los controles negativos.
6. verify_windows.py genera windows.json con la comprobación de los saltos completos y sus sufijos.
7. verify_bundle.py coteja los totales, los enlaces entre artefactos y las 15 huellas de SHA256SUMS.txt.

Los scripts sólo abren el disco de referencia en lectura. Verifican los resultados existentes antes de aceptar una reproducción. Se conservaron los hashes de las entradas en los JSON y el inventario local en SHA256SUMS.txt. No se crearon medios, capturas ni procesos de emulación.
