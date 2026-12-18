# Auxiliares activos y SSA de Windows 2000 — v58

Se inventariaron 3209 imágenes PE actuales y 62 módulos NE locales. Los dos archivos ausentes del inventario antiguo se resolvieron mediante copias locales con SHA-256 idéntico; no se reconstruyó ninguna ISO.

## Tres estados y finalidad de cada auxiliar

Se ejecutaron los selectores de 277 imágenes en cinco configuraciones: 1385 certificados separados por imagen, perfil y contrato. Se conservaron imagen en disco, imagen cargada y bytes posteriores a la inicialización. Son ejecuciones de componentes en Unicorn con entradas explícitas de cargador, familia de CPU y NtProtect; no son capturas de Windows arrancado ni pruebas de hardware físico.

Para Am386 se observaron 4394 transferencias a auxiliares: {'atomic_compatibility': 4031, 'bswap_compatibility': 336, 'other_compatibility': 27}. Los cuatro perfiles 486/Am5x86 conservaron las rutas nativas de estos selectores. Las referencias compartidas y los bytes de cada sitio están en `runtime-inventory.json` y `runtime/*/certificate.json`. La existencia de un desvío no demuestra su frecuencia.

Los 16 JMP de comprobación de identidad de controladores se mantienen separados. Sus bytes se conservaron en las 80 observaciones por perfil. No son auxiliares atómicos ni espacio libre autorizado. Los dos enganches #UD se verificaron en los núcleos; no se dedujo de ello que cada registro histórico fuera una entrada activa del despachador.

## Ventanas y pruebas

La búsqueda produjo 36 ventanas locales con 212 alternativas verificadas mediante Z3. Se comprueban todos los GPR completos y las banderas al final de la ventana. Las ventanas de copia terminan antes de memoria, control o escrituras parciales. Las regresiones compartidas distinguen la redefinición completa de una parcial, preservan bits altos y rechazan observaciones antes de eliminar el temporal.

El motor compartido combina MOV/XCHG, expresiones afines, relaciones posteriores a DIV/IDIV y longitudes exactas. Conserva la división original y sus caminos #DE. Una consulta general de división quedó UNKNOWN con el presupuesto inicial; no se admitió como prueba. La identidad modular se comprobó por composición a partir del contrato arquitectónico de división exitosa.

Las fronteras de instrucciones se verificaron mediante CFG; las entradas indirectas, los fallos de lectura de instrucciones y la integración de PCs de excepción siguen sin certificado. `effective-synthesis.json` registra también la búsqueda próxima a auxiliares instalados, incluidos sus rechazos. Los 44 grupos de copia encontrados en NE no reciben costes USE32.

## Mediciones y frentes

Se midieron 104 pares distintos en los cinco perfiles: 520 casos, con 16 muestras AB/BA, PIT de 1.193.182 Hz y 5.000 iteraciones por ventana. Los informes incluyen snapshots finales de ocho registros y EFLAGS. Los bancos se ejecutaron en escritorios privados nunca mostrados, sin discos ni ISO.

`measurements.csv` contiene los ahorros por codificación y CPU. `contract-frontiers.json` conserva las alternativas no dominadas con intervalos conservadores, dentro del contrato de cada imagen/RVA/CPU. Los costes absolutos incluyen instrumentación común; el ahorro es una diferencia emparejada. No se presentan como ciclos de manual, medidas de hardware físico ni aceleración observada dentro de Windows.

La regresión de 10 bytes confirma que la variante directa de 6 bytes ahorra aproximadamente un ciclo en Am386; la de 5 bytes empata allí y pierde unos dos ciclos en los perfiles 486/Am5x86. Estas medidas de regresión no se asignan a sitios ajenos automáticamente. Las mediciones de las ventanas reales se conservan por separado.

## Especialización diagnóstica y referencias

single-MUL permanece en un dominio independiente: reduce 65.536 intentos a uno y deja de detectar fallos posteriores a la primera multiplicación. Solo se conserva la habilitación para el ejecutable exacto de 86Box y configuraciones previamente cualificadas. El original sigue siendo la referencia para hardware o emuladores no verificados. No se extendió su autorización de integración.

La ISO v43 y el último disco de 86Box coinciden con sus SHA-256 conservados. No se modificaron binarios ni se promovió ninguna variante. Bytes certificados para reutilización: 0. Mejoras dentro de Windows y frecuencia por RVA: no medidas.

## Reproducción

Desde el directorio del proyecto, ejecutar con Python: `active_helpers_v58.py`, `enrich_helpers_v58.py`, `ssa_helpers_v58.py scan`, `ssa_helpers_v58.py synthesize`, `legacy_helpers_v58.py`, `runtime_helpers_v58.py --scope all`, `effective_windows_v58.py`. Las ROM de regresión se preparan con `costs_helpers_v58.py prepare` y `build`; las ventanas reales con `measure_windows_v58.py prepare`, `build --bank b000` y `all`. El lanzador requiere acceso al escritorio privado de Windows y reutiliza resultados completados. No ejecutar `prepare` sobre una revisión de mediciones ya sellada: crear una revisión nueva si cambian entradas. `report_helpers_v58.py` compila las tablas, comprueba referencias y genera este informe.

El código compartido y sus regresiones están en `superopt-shared-ssa-v58`; los nueve proyectos reciben adaptadores aditivos con hashes. No se copian offsets, medidas ni certificados de integración entre proyectos.
