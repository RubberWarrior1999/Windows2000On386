"""Rebuild the v64 report and source manifest from completed evidence."""
import hashlib,shutil,sys
from pathlib import Path
from dxt_v64_common import R,OUT,SHARED,read,put,sha,dependency

def main():
    audit=read(OUT/'audit/certificates.json');server=read(OUT/'server2003/summary.json');ssa=read(OUT/'SSA/summary.json');resume=read(OUT/'SSA/resume-validation.json');timing=read(OUT/'timing/analysis.json')
    rows=timing['rows'];table=[]
    for family in dict.fromkeys(r['family'] for r in rows if r['factor']=='unroll'):
        get=lambda factor,u:next(r for r in rows if r['family']==family and r['factor']==factor and r['unroll']==u and r['replicate']=='r1' and not r['control'])['mean_cycles_saved']
        table.append('| '+family+' | '+' | '.join(f'{get(f,u):+.3f}' for f,u in [('unroll',1),('unroll',2),('unroll',4),('unroll',8),('unroll',16),('observer',1),('observer',2)])+' |')
    modes=[]
    for mode in (16,32):
        for width in (8,16,32):
            values=[next(r for r in rows if r['factor']=='mode_width' and r['CPU']==cpu and r['family']==f'width-{width}' and r['mode']==mode and r['unroll']==2 and not r['control']) for cpu in ('am386-dx40','intel-dx2-66','intel-dx4-100','amd-am5x86-133','amd-am5x86-160')]
            modes.append(f'| {mode} | {width} | {values[0]["old_bytes"]} → {values[0]["new_bytes"]} | '+' | '.join(f'{v["mean_cycles_saved"]:+.3f}' for v in values)+' |')
    report=f'''# DXTMSFT y superoptimizador compartido — v64

6 de diciembre de 2026. Investigación experimental **sin integración**. RAW v62 e ISO v43 conservan sus SHA-256 esperados. No se crearon ni eliminaron discos de Windows o ISO. Todas las ROM se ejecutaron en escritorios privados nunca activados y sin discos conectados.

El resultado principal es la reproducción controlada del efecto de las capturas dentro del bucle sobre las cinco discrepancias Am386. Se completaron mediciones reales USE16/USE32 en los cinco modelos, una auditoría lógica acotada y certificados nuevos de estados finales para Server 2003. DXTMSFT sigue sin bytes certificados: sus contratos excepcionales, de concurrencia y observación no están cerrados.

## 1. Auditoría lógica

Se reprodujeron **696 registros de prueba: 679 UNSAT y 17 SAT**, sin cambios respecto a sus respuestas históricas; no apareció UNKNOWN en este conjunto. Se revisaron 44 contextos del modelo de pila: 43 dominios SAT y un dominio contradictorio UNSAT, conservado como regresión. Diez contextos tenían aprobación histórica dentro de su alcance; ninguno resultó aprobado con dominio no satisfacible en la selección examinada. Eso no convierte esas pruebas locales en certificados de integración.

Cada registro distingue dominio, alcanzabilidad de rutas, cobertura, teorema de estados finales y obligaciones excepcionales. Un UNSAT aislado no reconstruye su antecedente: donde faltaba constancia separada del dominio se registra `NOT_SEPARATELY_RECORDED_IN_THIS_PROOF`. El contexto real DXT tiene dominio SAT y continúa rechazado para integración.

La búsqueda de imports directos encontró `stack_contracts_v62.py`, `research_dxt_lanes_v63.py` y `perf_flag_synthesis_v59.py` en Windows 2000, además del auditor nuevo. No encontró otro proyecto con ese import directo. No cubre importaciones dinámicas, copias renombradas ni todos los certificados históricos. Las oportunidades v59 conservan sus condiciones y contraejemplos, sin nueva autorización.

Evidencia: [audit/certificates.json](research-v64/audit/certificates.json). El alcance está explicitado; no hay invalidación ni aprobación global.

## 2. DXTMSFT: original 151, semilla 142 y contextual 128

Imagen `ec026e082191b75b3ff2f00d3e9da0e43aea1dfd236fd846ecf1410f44beca36`, auxiliar RVA **0x58A00**. Las tres variantes están archivadas por contenido en `research-v64/domains`.

La variante 142 mantiene el dominio menos restrictivo. La 128 conserva interés para el camino reconocido, pero los ahorros de aproximadamente 18/8 ciclos siguen siendo mediciones históricas de ROM; no se repitieron aquí ni acreditan aceleración de Windows.

Se probaron separadamente dos dominios del predicado: IAT diferente, que evita las lecturas adicionales del proveedor, e IAT coincidente con código estable y legible. La equivalencia del predicado es UNSAT bajo dominios SAT, con cobertura de ambos resultados. Un contraejemplo SAT conserva la diferencia entre una fotografía de bytes y su estabilidad durante toda la ejecución.

El análisis de los operandos reales comprobó que las comparaciones de 142 y 128 tienen la misma huella máxima de **17 bytes, 0x7C57B5C0–0x7C57B5D0**, dentro de una página de 4 KiB; ocho y seis instrucciones CMP absolutas, respectivamente. Z3 demostró esa geometría. No demuestra igualdad de lecturas condicionales ni residencia durante toda la guarda: siguen pendientes estabilidad, observadores, permisos, posibles cambios de mapeo y recuperación. Tampoco cierra XCHG con memoria, COW, pila ni concurrencia.

El grafo de obligaciones deja abiertas `142_applicable`, `128_recognized_applicable` y el contexto real de bypass. Nueve bytes de la semilla o 23 de la contextual: unión **23**, nunca 32. **Cero certificados, asignados o reutilizados.** Véanse [contratos](research-v64/domains/contracts.json) y [huellas](research-v64/domains/guard-footprints.json).

## 3. Consumidores y cargas

La [matriz](research-v64/consumers/matrix.json) tiene **110 filas: 55 consumidores × dos rutas**. Conserva siete sitios observados y 224 llamadas reconocidas históricas, con 48 sitios aún sin observar. No se obtuvieron llamadas nuevas en Windows en esta revisión.

Los contadores originales son marginales: no se presentan como una medición conjunta. Se registran cotas conjuntas condicionadas a que ambos contadores cubran el mismo intervalo sin pérdidas o desbordamientos. No hay tasa por segundo ni frecuencia representativa del sistema. Cero fallback observado no significa código muerto.

Se prepararon cargas de ciclo de vida COM, superficies y Setup/Execute, filtros locales de IE y un proveedor de laboratorio para fallback dirigido. Su ejecución y el mapeo a los 48 consumidores siguen pendientes. El uso de superficies y Setup/Execute está fundamentado en la [documentación Microsoft de DirectX Transform](https://learn.microsoft.com/en-us/archive/msdn-magazine/2001/march/graphics-manipulate-digital-images-in-internet-explorer-with-the-directx-transform-sdk); no constituye evidencia de cobertura de nuestros RVA. Ningún consumidor tiene todavía el dominio contextual 128 cerrado.

## 4. Server 2003, separado de Windows 2000

Se comprobaron nuevamente los hashes de **1.423 imágenes**, sin omisiones, y se generaron **1.313 certificados de estados finales**, ligados a imagen, identidad PE de compilación, RVA, offset de archivo y bytes. Son 89 grupos de síntesis. Los 1.313 originales de este inventario usan operandos de 32 bits; la gramática ofrecida incluye aliases parciales.

Se conservan ocho GPR completos, temporales y flags. No se presume que un temporal esté muerto. Alcanzabilidad, referencias, observadores de código y fallos de lectura de instrucciones siguen abiertos; frecuencia y costes propios de esos sitios no se inventan. La prioridad por papel del módulo es una heurística, no un perfil dinámico.

La unión de intervalos potenciales es **{server['potential_union_bytes']} bytes**, cero certificados/reutilizados y cero trampolines retirados. No se importaron los 381 relays ni los 3.429 bytes de Windows 2000. [Inventario](research-v64/server2003/inventory.json), [certificados](research-v64/server2003/certificates), [libro](research-v64/server2003/space-ledger.json).

## 5. SSA por bytes y síntesis conjunta

`lane_ssa_v64.py` incorpora versiones SSA por byte, propagación de identidad, vivacidad retrospectiva, eliminación de escrituras muertas y una semilla simplificada fuera del presupuesto nuevo. Conserva los bytes superiores de registros parciales y verifica los 32 bytes de los ocho GPR. No modela por sí solo máscaras aritméticas, memoria ni observadores intermedios.

La aplicación a **{ssa['groups']} grupos** de ambos corpus conservó **{ssa['retained_prior']} alternativas** y añadió **{ssa['new_alternatives']}**, con **{ssa['proofs']} equivalencias**. Las nuevas proceden de eliminar escrituras muertas en las ventanas WIN32K/DANIM; no mejoran el mínimo ya conocido de cuatro bytes. No se afirma optimalidad global. Se exploraron {ssa['transitions']:,} transiciones con profundidad 4, límite 16.000 por grupo, beam 256 y 128 candidatos nuevos; semillas y originales fuera del límite.

Los 1.400 casos de codificación, 572 pruebas sintéticas, 498 alternativas v63 y contraejemplos históricos se mantienen. [Resultados SSA](research-v64/SSA/summary.json).

## 6. Límites y alcanzabilidad

Se revisaron las 24 coincidencias con presupuesto ampliado a 240.000 instrucciones y checkpoints. WIN32K pasa de 60.000 a **201.913** instrucciones directas y DANIM a **63.520**. OLEAUT32 conserva los límites directos observados. Diez coincidencias adicionales aparecen desde hipótesis de punteros reubicados; no se convierten en pruebas de alcanzabilidad.

Siguen apartadas siete coincidencias internas a prefijos 0x66 y cuatro patrones tabulares MSXML3. Hay colas pendientes en los recorridos de posibles punteros y entradas indirectas sin resolver. Una búsqueda sin referencias encontradas no acredita ausencia de observadores. [Detalle por RVA](research-v64/reachability/summary.json).

## 7. Desenrollado Am386 e instrumental

**26 arranques válidos, 9.280 registros y 580 comparaciones**, incluyendo 290 controles A/A. Además se conserva un piloto válido de 32 registros y el piloto fallido anterior, excluido de resultados. Ese fallo procedía de colocar la pila en 0xD0000; el banco corregido usa 0x7F000 en RAM convencional y verifica ESP después de cada retorno.

Código A/B copiado antes de medir al mismo buffer; selección real de segmento USE16 o USE32; 16 muestras por pareja con ABBA/ABBA/BAAB/BAAB. El cuerpo conserva la misma dirección de comienzo. Se variaron por separado desenrollado 1/2/4/8/16, alineación 0..28 en pasos de cuatro, dependencias, posición del final y capturas dentro del bucle. Los demás factores quedan fijados en cada contraste.

Ciclos ahorrados por operación en el modelo Am386, repetición 1; positivo favorece la candidata:

| Familia | u1 | u2 | u4 | u8 | u16 | capturas u1 | capturas u2 |
|---|---:|---:|---:|---:|---:|---:|---:|
{chr(10).join(table)}

La captura por iteración reproduce las cinco discrepancias históricas; al retirarla, los desenrollados se aproximan al mismo ahorro. Los controles de alineación, dependencia y final fijo no produjeron separación de las envolventes en esta cuadrícula. Las dos ejecuciones Am386 reprodujeron exactamente las medias: esto muestra determinismo del modelo en este montaje, no variabilidad estadística de hardware.

Se ha aislado una interacción del instrumental con la ejecución del modelo. Aún no se atribuye a un mecanismo concreto de prefetch: faltan trazas internas del ejecutable exacto y una comparación física. No se escoge el desenrollado favorable para aprobar candidatos; se conservan todos los datos.

La conversión es `ticks × CPU_Hz / (1193182 × operaciones)`, con `operaciones = iteraciones × desenrollado`. La linealidad de 256/1024/4096 operaciones pasó en las 60 series A/B dentro de dos ticks de tolerancia; el máximo residuo intermedio fue 36,877 ciclos por muestra. Los ticks registrados van de 16 a 2.879. Es una comprobación del reloj nominal del modelo, **no calibración independiente de un oscilador físico**. El contador es de 16 bits sin época de wraps; las pruebas son pequeños bucles acotados y no se extienden a ventanas largas sin ampliar el contador.

Las envolventes incluyen dispersión entre bloques y dos ticks de cuantización; no son intervalos de confianza. Las capturas de flags ocurren después del DEC del bucle; la conservación de flags de la ventana se demuestra separadamente mediante SMT.

## 8. USE16 y USE32 medidos

Tres MOV frente a XCHG más MOV, preservando el temporal completo bajo la operación parcial. Costes con u2 y 1.024 operaciones; todos los originales permanecen como semillas.

| Modo | Operando | Bytes | Am386 40 | DX2 66 | DX4 100 | Am5x86 133 | Am5x86 160* |
|---|---|---:|---:|---:|---:|---:|---:|
{chr(10).join(modes)}

*160 MHz es experimental. El cambio de modo invierte qué operaciones llevan 0x66. Las alternativas más pequeñas pero más lentas en modelos 486 se conservan junto al original. Los frentes son locales al contrato y montaje medido; no se dominan entre modos, observadores o sistemas. [CSV completo](research-v64/timing/comparisons.csv), [muestras y análisis](research-v64/timing/analysis.json), [semillas medidas](research-v64/timing/measured-seeds.json).

Estas cifras son de ROM en 86Box 5.2, sin dynarec. No son rendimiento dentro de Windows, NTVDM, Windows 9x ni hardware real. La metodología queda preparada para esos contextos, sin atribuirles resultados.

## 9. Contratos compartidos y espacio

`contract_library_v64.py` separa factibilidad, estados finales, rutas y cobertura; usa grafos de dependencias y componentes fuertemente conexas. El cierre es un punto fijo mínimo: ciclos de obligaciones no pueden producir capacidad certificada ficticia. Los libros se separan por SO, imagen y compilación, con unión de intervalos y etapas potencial/certificado/asignado/reutilizado.

Se adaptaron técnicas documentadas de XP486 R11 v5/v6 y NT4 v48; sus hashes están en `research-v64/shared-methodology.json`. No se trasladaron sus certificados, offsets ni mediciones. El nuevo protocolo genérico `superopt-shared-ssa-v61/timing_protocol_v64.py` puede utilizarse en NT4 IMUL; solo comparte aritmética PIT y controles, no resultados DXT.

## 10. Caché y rendimiento de búsqueda

Caché por contenido, consulta simplificada, versión Z3 y contrato completo. Publicación inmutable atómica, comprobación de hashes y rechazo de conflictos. La regresión Windows con ocho procesos y 128 publicaciones concurrentes pasó sin corrupción ni temporales sobrantes. UNKNOWN admite un presupuesto mayor; SAT/UNSAT decisivos se reutilizan antes que resultados inconclusos. La prueba de ese ciclo usa una respuesta UNKNOWN controlada; no pretende ser un timeout arquitectónico real.

La síntesis SSA tardó **{ssa['seconds']:.3f} s**, con **{ssa['cache_metrics']['seconds']:.3f} s** acumulados dentro de `solver.check`; el resto incluye generación, serialización y E/S. No se atribuye toda la diferencia a una sola causa. Reanudar conservó **{resume['groups_reused']} grupos y {resume['alternatives_retained']} alternativas**, sin repetir transiciones; el control independiente reutilizó **{resume['proof_queries_reused']} consultas** de los 35 grupos Windows 2000, **cero comprobaciones SMT nuevas**, en {resume['seconds']:.3f} s. Los 89 grupos Server se verificaron por contenido/modelo, sin nueva ejecución del solver en esa reanudación.

El checkpoint requiere hashes exactos de modelos, entradas y presupuestos; un modelo cambiado exige nueva revisión. La resolución incremental por push/pop y la reducción del coste de serialización quedan como trabajo posterior, no como aceleraciones ya medidas. [Checkpoint](research-v64/SSA/checkpoint-manifest.json), [reanudación](research-v64/SSA/resume-validation.json).

## 11. Conservación, regresiones y reproducción

Los tests finales están en `research-v64/regressions-final.txt`. Se conservan el caso de antecedente contradictorio, los errores de registros parciales, los fallos de guardas agrupadas y las diferencias de snapshots. La auditoría de preservación comprobó los archivos históricos seleccionados y las consultas, además de los medios:

- RAW v62: `71bd4ea06c53a3ea1a15dc2a3d25f5565853a21fe7e484c7ee5938adee266ba3`.
- ISO v43: `b7b54cff46ba4a757c3f65923e67b9084da9a66931fd0697750c20883269493e`.

Las fuentes de esta revisión, versiones de herramientas y hashes quedan en `research-v64/source-manifest.json`. El pedido original se archiva como `request-v64.txt`. Reproducción desde `win2000-386-plan`, usando el Python 3.14 y las dependencias existentes:

```powershell
python audit_dxt_contracts_v64.py
python dxt_domains_matrix_v64.py
python server2003_lanes_dxt_v64.py
python dxt_reachability_v64.py --budget 240000
python dxt_checkpoint_v64.py resume
python -m unittest test_contracts_dxt_v64 test_lane_ssa_dxt_v64 test_dxt_timing_v64 test_dxt_lanes_v63 test_permutation_grammar_v62 test_dxt_v62 test_dxt_v61
python analyze_dxt_timing_v64.py
python document_dxt_v64.py
```

`dxt_ssa_corpus_v64.py` hace una búsqueda nueva; para conservar los cálculos de esta revisión se usa `dxt_checkpoint_v64.py resume`. El archivo de fuentes permite reproducir la versión exacta en el árbol de proyecto conservado; no es un instalador autónomo de dependencias.

Para repetir ROM: `python dxt_timing_v64.py build --kind am386` (también `modes` o `calibration`) y `python dxt_timing_v64.py run --batch am386-00 --cpu am386-dx40 --tag r3`. Usar un tag nuevo, repetir todos los lotes de su manifiesto y los cinco perfiles donde corresponda. El lanzador debe poder crear un escritorio privado; si falla no recurrir a ventanas visibles. No ejecutar preparadores históricos de discos retirados. Estas órdenes no reconstruyen ni promocionan una ISO.

## 12. Obligaciones que continúan abiertas

No se certificaron los nueve ni los 23 bytes DXT. Faltan cierre de observadores de pila/código, concurrencia, COW, permisos, recuperación Windows en las instrucciones modificadas y dominio real de consumidores. También faltan nuevas cargas Windows para los 48 sitios y el fallback, cierre de entradas indirectas de los candidatos, temporización específica por imagen Server y atribución interna del efecto de prefetch.

Las pruebas MM A/B históricas siguen válidas dentro de su alcance, pero esta revisión no añade pruebas de instalación, arranque, escritorio, estabilidad prolongada ni equivalencia de todos los contextos excepcionales. **Cero binarios integrados, cero trampolines retirados, cero bytes certificados y ninguna nueva ISO.**
'''
    report_path=OUT.parent/'INFORME-v64.md';report_path.write_text(report,encoding='utf-8',newline='\n')
    source_names=['dxt_v64_common.py','audit_dxt_contracts_v64.py','dxt_domains_matrix_v64.py','server2003_lanes_dxt_v64.py','dxt_ssa_corpus_v64.py','dxt_reachability_v64.py','dxt_timing_v64.py','analyze_dxt_timing_v64.py','dxt_checkpoint_v64.py','test_contracts_dxt_v64.py','test_lane_ssa_dxt_v64.py','test_dxt_timing_v64.py','document_dxt_v64.py','boot_86box_private_v14.py','research_dxt_lanes_v63.py','mixed_lane_costs_v63.py','diagnostic_costs_v57.py','dxt_shared_v61.py','stack_contracts_v62.py','active_helpers_v58.py','direct_386_backend.py','validate_movzx_boundary_v46.py']
    sources=[R/n for n in source_names]+[SHARED/n for n in ['contract_library_v64.py','lane_ssa_v64.py','timing_protocol_v64.py','lane_permutation_search.py','permutation_grammar.py','flag_grammar.py','stack_liveness.py']]
    sources=[R.parent/'nt4-386-audit'/p.name if p.name=='boot_86box_private_v14.py' else p for p in sources]
    files=[]
    for p in sources:
        digest=sha(p);dest=OUT/'source-objects'/digest/p.name;dest.parent.mkdir(parents=True,exist_ok=True)
        if dest.exists():assert sha(dest)==digest
        else:shutil.copyfile(p,dest)
        files.append(dict(source=str(p),archive=str(dest),sha256=digest))
    request=Path(r'C:\Users\user\.codex\attachments\9878adc7-9cd9-4cb6-aa61-64191d3b5c45\Texto pegado.txt');dest=OUT/'request-v64.txt'
    if dest.exists():assert sha(dest)==sha(request)
    else:shutil.copyfile(request,dest)
    z=dependency('z3');cs=dependency('capstone');ks=dependency('keystone')
    put('source-manifest.json',dict(files=files,request_sha256=sha(dest),report_sha256=sha(report_path),Python=sys.version,Z3=z.get_version_string(),capstone=cs.__version__,keystone=ks.__version__,emulator=dict(path=str(R.parent/'nt4-386-audit/emulator52/86Box.exe'),sha256=sha(R.parent/'nt4-386-audit/emulator52/86Box.exe')),ISO_modified=False,RAW_modified=False,prior_evidence_preserved=True))
    print(report_path)

if __name__=='__main__':main()
