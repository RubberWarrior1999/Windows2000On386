"""Rebuild the local research report, preserving the unqualified-space boundary."""
import json
from pathlib import Path
from contracts_v61 import OUT,put
from active_helpers_v58 import R,read,sha

def main():
    directory=OUT/'DXTMSFT';seed=read(directory/'permanent-seed.json');fault=read(directory/'user-fault-results.json');perms=read(directory/'permutations.json');costs=read(directory/'permutation-PIT/results.json');corpus=read(directory/'structural-corpus.json');guest=read(directory/'windows-frequency/guest-log.json')
    assert seed['certified_free_bytes']==0 and seed['integration_certificate'] is None and fault['passed']
    lines=['# DXTMSFT: revisión independiente v61','',
        'La variante XCHG de **142 bytes** queda conservada como semilla permanente, frente al cuerpo de 151 bytes. No se ha integrado ni se han liberado sus nueve bytes. La referencia estricta y las ISO no se modificaron.','',
        '## Identidad y espacio','',f"- Imagen Windows 2000: `{seed['source_image']['path']}`.",f"- SHA-256 de imagen: `{seed['source_image']['image_sha256']}`.",f"- Auxiliar: RVA `0x{seed['RVA']:X}`; 55 consumidores en `consumers.json`.",f"- Semilla de 142 bytes: SHA-256 `{seed['candidate_sha256']}`.",f"- Intervalo potencial: `[0x{seed['recovered_interval'][0]:X}, 0x{seed['recovered_interval'][1]:X})`, nueve bytes contados una sola vez.",'- Espacio certificado: **0 bytes**. Reducción certificada de archivo/memoria: **0**. Trampolines eliminados: **0**.','',
        '## Firma reconocida y fallback','',
        f"Los primeros {seed['recognized_guard_prefix_unchanged_bytes']} bytes son idénticos, incluyendo las comprobaciones y el camino reconocido. El fallback conserva el destino, los registros vivos, los flags y la limpieza de argumentos bajo el contrato de accesos de pila completados. Se sustituye una permutación de cinco instrucciones por `XCHG EAX,[ESP]` (`87 04 24`). Esta forma de memoria ocupa tres bytes y tiene LOCK implícito; las formas cortas `90+rd` sólo intercambian registros.",
        '', 'No se ha aprobado una mejora nueva del camino reconocido. `recognized-path-review.json` documenta las propuestas de agrupación de comparaciones, constantes compactas y base inmediata: cambian accesos, reubicaciones o flags observables ante fallos, o requieren contratos aún no demostrados. No se suprimen las firmas ni el fallback.','',
        '## Demostraciones y permutaciones','',
        f"La búsqueda acotada exploró {perms['expanded']} transiciones hasta profundidad cuatro y ocho bytes; produjo {len(perms['alternatives'])} alternativas con pruebas Z3 bajo contratos explícitos. La gramática de v57/v58 se reutiliza por hash, pero las pruebas se generan nuevamente. No se afirma optimalidad global ni Pareto medido para las alternativas sin medición.",
        '', 'La demostración del relay usa memoria direccionada por bytes y compara los ocho GPR y las palabras vivas de pila. Hay un contraejemplo SAT si un observador lee la ranura descartada bajo ESP: el cuerpo original escribe allí al guardar ECX y el nuevo no. Por tanto, esa ranura debe ser privada y no observable; el resultado UNSAT de registros no elimina esta obligación.','',
        '## Mediciones separadas por CPU','',
        'Ciclos ahorrados en el **modelo 86Box**, cuerpo completo, PIT de 1.193.182 Hz; valores positivos favorecen la variante de 142 bytes. No son ciclos medidos en hardware físico ni una mejora dentro de Windows. Se mantuvo el costo de LOCK de XCHG, las guardas, llamadas y preparación/restauración. El cuerpo de usuario se temporizó en la ROM a Ring 0; la validación funcional Ring 3 se hizo por separado.','',
        '| CPU | Reconocido u1 | Fallback u1 | Fallback u2 |','|---|---:|---:|---:|']
    cpus=list(dict.fromkeys(x['CPU'] for x in seed['measurements']))
    for cpu in cpus:
        get=lambda p,u:next(x['cycles_saved'] for x in seed['measurements'] if x['CPU']==cpu and x['path']==p and x['unroll']==u)
        lines.append(f'| {cpu} | {get("recognized",1):.3f} | {get("fallback",1):.3f} | {get("fallback",2):.3f} |')
    lines+=['', 'Las dos series completas usan 500 operaciones, desenrollado 1/2 y 16 muestras ABBA. Los intervalos y ticks brutos están vinculados por SHA-256 en `permanent-seed.json`; las repeticiones no acreditan estabilidad prolongada del sistema.', '',
        f"Se añadieron {len(costs['rows'])} comparaciones independientes de ventanas de permutación, también con los cinco perfiles. Incluyen XCHG corto/ModR/M y MOV con temporal redefinido. Los registros completos y flags coinciden en todos los extremos. La prueba con AX usa prefijos en **USE32**, no mide USE16. La calibración relativa de 160/133 MHz es {costs['profile160_ratio']:.6f}, esperado {costs['profile160_expected_ratio']:.6f}; validación: {costs['profile160_calibrated']}. 160 MHz sigue siendo experimental.", '',
        '## Recuperación #PF/IRET','',
        '100 casos ejecutados: original y candidato × diez escenarios × cinco CPU. La ROM entra en Ring 3 mediante IRET, recibe #PF con pila de TSS, guarda el contexto y reanuda mediante IRET. Comprueba lectura de firma/IAT no presentes, acceso al destino no presente, escritura con COW sintético del destino y la pila, lectura de instrucciones no presente, denegación de página de supervisor y fallback con COW. Se comprueban CS/SS, bit U/S del error, registros completos, flags finales y conservación del respaldo original en COW. Las cinco series pasan.', '',
        '**Límite:** el paginador es de laboratorio. No demuestra COW del gestor de memoria de Windows, stack overflow, SEH/unwind, fallos en cada instrucción interna, observadores asíncronos, cambios concurrentes de mapeo ni concurrencia real en hardware. El informe conserva los contextos que difieren, sin exigir identidad TF/#DB. Ninguna prueba ROM genera un certificado de integración.', '',
        '## Frecuencias dinámicas','',
        'La copia desechable conserva 55 contadores por sitio y dos por camino. La carga intenta crear/liberar 32 objetos por cada clase DXT disponible y mantiene el módulo cargado. Cuenta ejecuciones; no mide tiempo. La instrumentación, el programa, la imagen origen, las reubicaciones retiradas de los operandos reemplazados y la copia de disco están documentados por hash.', '',
        f"Estado de la carga Windows: {'completada' if guest['completed'] else 'no completada'}; frecuencia cualificada: **{guest['frequency_qualified']}**. Los contadores no observados permanecen desconocidos, no cero. Véase `windows-frequency/guest-log.json` y la evidencia de arranque vinculada. Esta carga de componentes no representa por sí sola el escritorio o las aplicaciones reales.", '',
        '## Generalización entre proyectos','', '| Proyecto | Imágenes únicas examinadas | Relays estructurales |','|---|---:|---:|']
    for project in ['Windows2000','NT4','XP386','Server2003']:lines.append(f"| {project} | {corpus['unique_images'].get(project,0)} | {corpus['counts'].get(project,0)} |")
    lines+=['',f"`structural-corpus.json` registra identidad, RVA local, alcance del corpus y {len(corpus['unavailable'])} entradas no disponibles o no concordantes. Secciones ejecutables y coincidencias de desensamblado no bastan para certificar entradas, guardas o lectores. Las versiones históricas de Server 2003 se mantienen separadas. No se trasladan offsets, frecuencias, costes ni certificados de Windows 2000.", '',
        '## Condiciones que impiden liberar los nueve bytes','']
    lines+=['- '+x for x in seed['blocking_obligations']]
    lines+=['', 'Optimizar un cuerpo compartido contabiliza nueve bytes una sola vez. Retirarlo por completo exige cerrar los 55 consumidores y todas las referencias/lectores del cuerpo; no se usa la capacidad futura del propio cuerpo para justificar circularmente esas retiradas. Sin frecuencias cualificadas y certificados locales no se calcula un ahorro acumulado ni se autoriza ocupación de la región.', '',
        '## Reproducción','', 'Desde `C:\\Users\\user\\Downloads`, con el Python local de 64 bits:', '', '```powershell',
        "$py = 'C:\\Users\\user\\AppData\\Local\\Programs\\Python\\Python314\\python.exe'",
        "& $py win2000-386-plan/dxt_shared_v61.py",
        "& $py win2000-386-plan/dxt_structural_v61.py",
        "& $py win2000-386-plan/dxt_fault_rom_v61.py build",
        "# run --cpu <perfil> --tag <etiqueta-nueva>, luego analyze con esa etiqueta",
        "& $py win2000-386-plan/dxt_permutation_costs_v61.py build",
        "# run --cpu <perfil>, luego analyze; conservar los resultados anteriores",
        "& $py win2000-386-plan/test_dxt_v61.py",
        "& $py win2000-386-plan/report_dxt_v61.py", '```', '',
        'Los lanzadores usan escritorios privados nunca activados. La carga Windows se prepara con `dxt_windows_frequency_v61.py build`, `prepare`, `run`; `prepare` exige un destino nuevo. No se adjuntan la ISO ni el disco conservado. Los resultados existentes no deben sobrescribirse para simular una repetición.']
    (directory/'INFORME.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')
    put('DXTMSFT/review-status.json',dict(seed_preserved=True,potential_bytes=9,certified_bytes=0,trampolines_removed=0,ROM_cases=100,ROM_passed=fault['passed'],new_permutation_PIT_comparisons=len(costs['rows']),Windows_workload_completed=guest['completed'],Windows_frequencies_qualified=guest['frequency_qualified'],integration_approved=False,remaining=seed['blocking_obligations']))
    print('DXT v61 report regenerated; no integration certificate',flush=True)

if __name__=='__main__':main()
