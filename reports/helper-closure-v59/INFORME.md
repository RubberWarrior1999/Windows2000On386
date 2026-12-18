# Cierre de auxiliares y reutilización de espacio — Windows 2000 v59

## Inventario de transferencias

Las 4.394 transferencias observadas en el perfil Am386 apuntan a **3579 entradas únicas**: 3216 atómicas, 336 BSWAP y 27 de otra compatibilidad. Las 4.031 transferencias atómicas se desglosan por instrucción como `{'xadd': 2594, 'cmpxchg': 241, 'InterlockedIncrement': 855, 'InterlockedDecrement': 338, 'InterlockedExchangeAdd': 3}`. Hay **178 auxiliares compartidos**. La identidad de un auxiliar es imagen SHA-256 + RVA; cuerpos parecidos en otras imágenes no son la misma región.

`transfers.csv` y `inventory.json` enlazan módulo, imagen, instrucción/ventana original, offset de archivo, RVA, tamaño del desvío, cuerpo auxiliar, función inferida y contrato. `helpers.csv` enumera cada conjunto completo de sitios que debe retirarse conjuntamente. Los nombres exportados y raíces CFG son evidencia de pertenencia inferida, no símbolos PDB ni cierre de todas las entradas. Se encontró pertenencia de función para 1069 de las 4.394 transferencias; el resto figura como desconocido.

| Módulo | RVA del auxiliar | Sitios dependientes | Bytes del cuerpo |
|---|---:|---:|---:|
| dxtmsft.dll | `0x58a00` | 55 | 151 |
| netcfgx.dll | `0x89b10` | 36 | 151 |
| iepeers.dll | `0x3be00` | 27 | 151 |
| itircl.dll | `0x25000` | 27 | 151 |
| rtm.dll | `0x1a3b0` | 24 | 150 |
| rpcrt4.dll | `0x6f110` | 19 | 150 |
| netman.dll | `0x1ad10` | 18 | 151 |
| dxtrans.dll | `0x33e00` | 16 | 151 |
| oleprn.dll | `0x1bb10` | 16 | 151 |
| dmstyle.dll | `0x15d10` | 15 | 151 |

La suma de cuerpos declarados es 1308597 bytes; no representa espacio libre ni reducción de archivo/RAM. Las intersecciones de regiones se conservan como obligaciones de propietarios conjuntos. Las 16 comprobaciones de identidad de controladores permanecen separadas y no se consideran auxiliares atómicos ni espacio recuperable.

## Referencias y contratos de liberación

Se contrastaron los bytes cargados y efectivos con las capturas v58 verificadas por SHA-256. Son ejecuciones de componentes con familia de CPU y un procesador explícitos, no capturas de Windows arrancado. La aprobación del selector no equivale a certificar concurrencia, fallos o integración de cada auxiliar.

El análisis recursivo, limitado a 120.000 instrucciones por imagen/estado, distingue saltos directos, materialización de direcciones, operandos de memoria, punteros reubicados y posibles fuentes de copia. Conserva los accesos internos por separado. Las entradas indirectas, segmentos/DF de copias, referencias externas, comprobaciones de bytes, metadatos de selectores y contextos de excepción sin resolver impiden emitir un certificado de espacio libre. La ausencia de una referencia encontrada no se trata como prueba de ausencia.

Si una imagen en disco no puede releerse, `inventory.json` registra el error y analiza los metadatos de su captura v58 con SHA-256 verificado. La reconstrucción del contenedor PE se hace únicamente en RAM para interpretar directorios; no se presenta como el archivo original recién verificado.

Retirar un sitio significa sustituirlo mediante una implementación 386 compatible y certificada. No significa volver a ejecutar XADD/CMPXCHG/BSWAP nativos en el 386. El cierre también exige impedir que un selector o una ruta de restauración vuelva a instalar el desvío.

## Cruce con mediciones y SSA

Se enlazaron los 104 pares medidos, 520 combinaciones par/CPU, con sus 36 ventanas e imágenes locales. Se priorizan únicamente ahorros simultáneos de bytes y ciclos cuyo límite inferior medido sea positivo. La frecuencia por RVA sigue sin medirse: no se inventa ahorro acumulado ni se suman alternativas incompatibles de una misma ventana.

| Perfil | Alternativas con bytes y ciclos positivos | Ventanas distintas |
|---|---:|---:|
| am386-dx40 | 14 | 3 |
| amd-am5x86-133 | 73 | 32 |
| amd-am5x86-160 | 73 | 32 |
| intel-dx2-66 | 73 | 32 |
| intel-dx4-100 | 75 | 33 |

`ranked-alternatives.json` conserva los intervalos PIT, distancia al desvío activo más cercano y coincidencia de función inferida. Hay 0 alternativas medidas a menos de 1.024 bytes de un sitio activo. La proximidad por sí sola no certifica espacio contiguo ni alcance de una reintegración. Las 87 coincidencias cercanas de la búsqueda anterior no demostraron todas sus fronteras de instrucción; no se incorporan como productores. Las relaciones SSA DIV/IDIV permanecen como descubrimientos con obligaciones de ventana completa, no como bytes recuperados.

## Modelo entero binario

El modelo compartido incorpora productores, consumidores y cierres. Cada cierre exige retirar todos los sitios dependientes y todas las demás referencias. Cada colocación consume un intervalo físico concreto, con ajuste y alcance certificados; no se mezclan huecos disjuntos por sumar sus tamaños. Las alternativas de un sitio son excluyentes. El orden de dependencias impide ciclos que pretendan financiarse con su propio espacio futuro. Las regiones solapadas no pueden gastarse dos veces.

Las variables están aisladas por proyecto/imagen/CPU/contrato. El dominio del certificado debe coincidir. UNKNOWN no autoriza selección. Se guardan problemas y fórmulas SMT reproducibles. En los 416 dominios locales, la selección de integración es **0**, porque aún faltan certificados de entradas, lectura/copia, excepciones y colocación. Espacio certificado, reutilización efectiva y reducción de archivo/RAM: **0 bytes**.

## DIBENG y separación de proyectos

Se volvieron a leer tres imágenes locales DIBENG de Windows 98 FE, 98 SE y Me: 42 recetas por imagen, **126 lecturas de descriptores/copias exactas**. La regresión de Unicorn reproduce el acceso inválido cuando bytes del desplazamiento de un salto se copian como instrucciones. No es una nueva observación del generador ejecutándose dentro de Windows.

Se comparte la regla de proteger fuentes de copia, tablas y lecturas de código. No se trasladan sus offsets a Windows 2000. `server2003-helper-closure-v29/adapter.py` admite solamente entradas y certificados locales de Server 2003: sus resultados no se mezclan con este inventario ni con estas mediciones.

## Reproducción y conservación

Desde Downloads, ejecutar con Python 3.14:

```text
python win2000-386-plan/helper_closure_v59.py
python win2000-386-plan/template_read_audit_v59.py
python win2000-386-plan/allocate_helpers_v59.py
python win2000-386-plan/report_closure_v59.py
python -m unittest discover -s superopt-shared-ssa-v58 -p "test_*closure*.py" -v
```

El primer paso reanuda el análisis de referencias ya publicado por contenido. Requiere las imágenes/capturas y resultados v58 vinculados en `provenance.json`. No regenera ISO ni inicia Windows. Las mediciones anteriores conservan sus ROM y resultados originales; no se vuelven a medir para este cruce.

La ISO v43 y el disco estricto coinciden con sus SHA-256 de referencia al finalizar. No se modificaron binarios, selectores, referencias estrictas ni ISO. La guía histórica de regeneración permanece en `documentation/maintenance-20261203`.

## Lecturas de implementaciones y ventanas productoras

Se registraron 381 contratos únicos auxiliar/guardia de lectura de implementaciones importadas. Las comprobaciones de puntero y bytes forman parte de su finalidad. `external-code-read-contracts.json` contrasta proveedores locales identificados mediante la IAT; las capturas independientes no acreditan su orden simultáneo de carga dentro de Windows.

`producer-read-inventory.json` audita las 36 ventanas medidas originales, con presupuesto independiente de 60.000 instrucciones por estado. Distingue capturas v58 de mapas virtuales de disco. `window-state-bindings.json` conserva las comprobaciones por imagen y CPU, sin suponer que los auxiliares 386 están activos en 486.

Para reproducir esas dos comprobaciones adicionales, ejecutar `python win2000-386-plan/producer_reads_v59.py` y `python win2000-386-plan/import_guard_reads_v59.py` antes del informe.
