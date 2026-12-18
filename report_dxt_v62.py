"""Current report; historical v61 script is retained as source history only."""
from contracts_v61 import OUT,put
from active_helpers_v58 import R,read

def main():
    root=OUT/'DXTMSFT';seed=read(root/'permanent-seed.json');stack=read(root/'stack-liveness-v62.json');corpus=read(root/'permutation-corpus-v62/summary.json')
    costs=read(root/'joint-permutation-PIT-v62/results.json');relay=read(root/'relay-fault-results-v62-r2.json');perms=read(root/'permutations.json')
    completed=list((root/'windows-frequency').glob('validated-r*.json'));validated=max(completed,key=lambda p:int(p.stem.split('-r')[-1])) if completed else root/'windows-frequency/validated-r2.json';tag=validated.stem.split('validated-')[-1]
    guest=read(validated) if validated.exists() else dict(MM_AB_passed=False,frequency_qualified=False,MM_AB_errors=['Ensayo Windows pendiente de validación'],frequency_errors=['Contadores todavía no cualificados'])
    assert seed['certified_free_bytes']==0 and relay['passed']
    lines=['# DXTMSFT y permutaciones: revisión v62','',
      '**Estado: investigación, sin integración.** Se conserva la semilla XCHG de 142 bytes, fuera del presupuesto nuevo. Nueve bytes potenciales; **cero certificados, cero trampolines retirados**. Las referencias estrictas y las ISO no se modificaron.','',
      '## Identidad','',
      f"Imagen Windows 2000: `{seed['source_image']['path']}`. SHA-256: `{seed['source_image'].get('image_sha256',seed['source_image'].get('sha256'))}`.",
      f"Auxiliar RVA `0x{seed['RVA']:X}`, 151→142 bytes; IAT RVA `0x1090`; 55 consumidores. Semilla SHA-256 `{seed['candidate_sha256']}`. Intervalo potencial `[0x{seed['recovered_interval'][0]:X},0x{seed['recovered_interval'][1]:X})`. Los RVA y bytes efectivos individuales constan en `consumers.json`.", '',
      '## Vivacidad de pila y contrato Performance','',
      '`superopt-shared-ssa-v61/stack_liveness.py` analiza bytes y direcciones modulares de 32 bits, sobrescritos completos/parciales, alias condicionados, punteros escapados, llamadas, reentrada, excepciones y observadores asíncronos. UNKNOWN, entradas indirectas no cerradas y cobertura incompleta quedan pendientes. No presupone una red zone ni que toda memoria bajo ESP esté muerta.', '',
      f"Las {stack['regressions_passed']} regresiones pasan. Las evidencias se vinculan a proyecto, imagen, CPU, contrato y verificador. El modelo de direcciones lineales requiere un cierre separado de alias físicos y lectores de código. El análisis local nunca emite un certificado de integración.", '',
      'En DXT, PUSH ECX deja una diferencia **transitoria** en `[ESP-4]`. El `PUSH [ESP+4]` común posterior sobrescribe esa misma ranura con los flags guardados. Z3 demuestra igualdad del array completo de memoria, ocho GPR, entrada de POPFD y destino de RET al terminar el fallback normal. La regresión SAT de la ventana corta permanece: un observador intermedio puede distinguir el residuo antes del sobrescrito. Una escritura demostrablemente muerta no se conserva sólo por reproducir TF/#DB.', '',
      '## Permutaciones y coste por CPU','',
      '`PUSH/MOV/MOV/MOV/POP` admite condicionalmente `XCHG EAX,[ESP]` (`87 04 24`). La forma de memoria tiene bloqueo implícito, permisos y recuperación propios. No equivale a la forma corta de registros `XCHG EAX,ECX` (`91`). El [manual original 80386](https://pdos.csail.mit.edu/6.828/2018/readings/i386/XCHG.htm) especifica el bloqueo con memoria y la conservación de flags. Sus ciclos documentados se separan de las mediciones siguientes.', '',
      f"La síntesis MOV/XCHG exploró {perms['expanded']} transiciones hasta profundidad {perms['max_depth']} y ocho bytes, con contratos separados de registros vivos, temporal muerto y temporal conservado. Es una búsqueda acotada, sin afirmación de optimalidad global.", '',
      '`MOV T,A; MOV A,B; MOV B,T` puede convertirse en `XCHG A,B; MOV T,B`, conservando también el valor final de T. Se prueban los GPR completos y los contenedores de registros parciales. Se midieron seis familias más un control en cinco perfiles: **35 comparaciones**, 16 muestras ABBA, 500 iteraciones y desenrollado 2.', '',
      '| Perfil | EAX, 6→3 bytes | AX en USE32, 9→5 bytes |','|---|---:|---:|']
    cpus=list(dict.fromkeys(r['CPU'] for r in costs['rows']))
    for cpu in cpus:
        get=lambda family:next(r['cycles_saved'] for r in costs['rows'] if r['CPU']==cpu and r['family']==family)
        lines.append(f'| {cpu} | {get("keep-temp-EAX"):+.3f} | {get("keep-temp-AX"):+.3f} |')
    lines+=['', 'Positivo significa ciclos ahorrados en **86Box**. Las variantes de 32/8 bits suelen ahorrar espacio pero añadir aproximadamente un ciclo en los 486. Las de 16 bits usan prefijos en USE32: esto no mide USE16. Los ticks, intervalos y estados están en `joint-permutation-PIT-v62/results.json`.',
      f"La calibración relativa 160/133 MHz dio {costs['profile160_ratio']:.6f}, frente a {costs['profile160_expected_ratio']:.6f}; validación: {costs['profile160_calibrated']}. 160 MHz sigue siendo experimental. Se conservan {len(read(root/'permanent-permutation-seeds-v62.json')['seeds'])} semillas originales/alternativas por CPU, cargo cero al presupuesto. Una mediana ruidosa no basta para descartar el original.", '',
      'La gramática portable `superopt-shared-ssa-v61/permutation_grammar.py` genera MOV y XCHG en USE16/USE32, con operandos de 8/16/32 bits. Se decodificaron y verificaron 1.400 codificaciones. Esto valida las codificaciones USE16, no sus tiempos. La síntesis conserva las alternativas anteriores aunque cambie su selección de representantes.', '',
      'El cruce local encontró 384 ventanas próximas a auxiliares: 381 dentro de sus cuerpos y tres junto a transferencias atómicas. Estas últimas están en NTFS RVA 0x113C2, NTOSKRNL 0xFFA6E y NTKRNLMP 0x10440A, vinculadas a sus imágenes en `helper-proximity-v62.json`. Sus bytes exactos `8B CF 8B F8 8B C1` → `97 89 C1` se midieron separadamente: ahorran tres bytes y aproximadamente un ciclo en Am386, pero añaden aproximadamente uno en los 486. Son diez comparaciones adicionales con controles; no acreditan retirar el desvío cercano.', '',
      'La prueba del relay con sobrescrito común se instanció sobre 381 cuerpos locales, verificando bytes, extensión del helper y ausencia de saltos del prefijo hacia la parte desplazada. La unión de intervalos potenciales por imagen es 3.429 bytes del catálogo, no capacidad disponible ni reducción real del sistema. No se importan los tiempos de DXT a esos cuerpos; referencias, observadores, medición local y certificados permanecen pendientes.', '',
      '## Auxiliar compartido y camino reconocido','',
      'La variante 142 conserva el camino reconocido. En las mediciones previas del cuerpo completo 151→142, el fallback ahorra aproximadamente siete ciclos en Am386 y queda en el ruido en los 486. Los 20 resultados de caminos y desenrollados 1/2 están vinculados por hash en `permanent-seed.json`. Incluyen guardas, llamadas y preparación/restauración; se temporizaron en Ring 0, no dentro de Windows.', '',
      'La candidata contextual de **128 bytes** agrupa comparaciones y acepta exactamente los mismos 17 bytes de firma, incluida F0/NOP. Sus seis consultas Z3 conservan los rechazos por lectura adicional que puede fallar, cambios concurrentes de código, flags de XOR/INC ante fallo y acceso extra de PUSH inmediato. Las 96 pruebas de componente pasan. Requiere estabilidad de bytes/mapeos, RAM ordinaria y cierre de observadores excepcionales; compartir página no demuestra estabilidad temporal.', '',
      'En PIT, 128 frente a 142 ahorra aproximadamente 18 ciclos en el camino reconocido del Am386 y ocho en los modelos 486; fallback queda en el ruido. Las 15 comparaciones están en `context-guard-v62/PIT-u1/results.json`. Su dominio **no está demostrado en Windows**; no desplaza la semilla 142 bajo el contrato menos restrictivo ni autoriza fusionar lecturas en general.', '',
      '## Fallos y recuperación','',
      'Las 100 pruebas previas cubren CPL3, #PF/IRET, firma/IAT, destino, COW sintético de datos/pila, lectura de instrucciones, permisos de supervisor y fallback. Se añadieron **30 ejecuciones** dentro del relay cambiado: pila residente, ausente y sólo lectura, en cinco CPU. Todas recuperan el mismo estado final.', '',
      'Los contextos de fallo sí difieren en GPR/ESP/EIP. 86Box registró error 4 para página ausente y 7 para escritura protegida en ambas variantes. Es una observación de los modelos, no una garantía de hardware. El [manual 80386, 9.8.14](https://pdos.csail.mit.edu/6.828/2018/readings/i386/s09_08.htm) distingue causa, privilegio y lectura/escritura en el error de #PF. Reanudar correctamente no demuestra que todo manejador sea indiferente al contexto.', '',
      'La primera ROM dirigida al relay saltaba incorrectamente al punto de captura; queda conservada como montaje fallido y excluida. La revisión r2 entra en la instrucción modificada y exige los fallos previstos. Las ROM no certifican Windows MM, stack overflow, concurrencia ni observadores arbitrarios.', '',
      '## Ensayo real de Windows y frecuencias','',
      'Se utilizó una copia comprimida desechable del checkpoint protegido v58, con 86Box en escritorio privado nunca activado, sin ISO. El primer intento v47 no arrancó. El primero del checkpoint v58 llegó al escritorio pero no dejó registro: Windows usa D: y el programa abría C:. La revisión r2 obtiene la unidad con GetWindowsDirectoryA.', '',
      f"Ensayo validado {tag}: A/B Windows cualificado **{guest['MM_AB_passed']}**; frecuencias cualificadas **{guest['frequency_qualified']}**.",
      'La revisión r3 abre el registro y ejecuta la prueba de memoria antes de cargar OLE32 dinámicamente; sólo importa KERNEL32 al arrancar. Cada revisión conserva su ejecutable y manifiesto anteriores.']
    if validated.exists():
        lines += [f"Se analizaron {len(guest['MM_AB_calls'])} registros y {len(guest['MM_AB_pair_checks'])} pares. El ensayo cubre lectura IAT NOACCESS, escritura READONLY, PAGE_GUARD, fallback y FILE_MAP_COPY con respaldo compartido intacto, comparando ocho GPR y flags finales. Es un hilo y un perfil: no cierra fallos dentro del XCHG de pila ni observadores asíncronos."]
        if guest['frequency_qualified']:
            lines += [f"Consumidores observados: {sum(x>0 for x in guest['consumer_deltas'])}/55; llamadas: {sum(guest['consumer_deltas'])}; reconocido: {guest['recognized_delta']}; fallback: {guest['fallback_delta']}. Los conteos por RVA están en `windows-frequency/measured-consumers-{tag}.json`. Cero significa cero observado en esta carga, no código muerto. Las rutas se cuentan de forma agregada; no hay una matriz consumidor×ruta ni un perfil de todas las aplicaciones."]
            lines += ['', '| RVA del consumidor | Llamadas observadas |','|---|---:|']
            lines += [f"| 0x{item['RVA']:X} | {count} |" for item,count in zip(guest['consumer_map'],guest['consumer_deltas']) if count]
            if guest['fallback_delta']==0:lines += ['', 'Esta carga sólo ejecutó el camino que la variante 142 conserva. No aporta evidencia de una mejora de velocidad de 142 frente a 151; el ahorro de espacio es una cuestión separada. Falta una carga que ejerza el fallback y los 48 consumidores restantes.']
    lines += ['']+['- Pendiente o fallo: '+x for x in guest.get('MM_AB_errors',[])+guest.get('frequency_errors',[])]+['',
      'La instrumentación comprueba todos los sitios, wrappers y helper cargados, y retira las reubicaciones de los operandos sustituidos. Sus accesos extra impiden usarla como certificado de integración o como medida de rendimiento.', '',
      '## Corpus independiente por proyecto','', '| Proyecto | Imágenes únicas | Permutaciones con temporal | Relays |','|---|---:|---:|---:|']
    for project in ['Windows2000','NT4','XP386','XP486','Server2003']:
        count=lambda family:corpus['counts'].get(project+':'+family,0)
        lines.append(f"| {project} | {corpus['image_counts'].get(project,0)} | {count('register_swap_preserve_temporary')} | {count('stack_relay')} |")
    lines+=['',f"Inventario: {corpus['queued_images']} rutas; pendientes: {corpus.get('remaining_paths','desconocidas')}. La cola reparte turnos por proyecto y reanuda pendientes sin repetir las pruebas cacheadas. El índice de tamaño/fecha sólo programa trabajo; hay que recalcular SHA-256 antes de integrar. El alcance es PE USE32, no NE/USE16.", '',
      'Son coincidencias decodificadas, no pruebas de alcanzabilidad. Los 381 relays exactos pertenecen a Windows 2000. Cada imagen conserva su SHA-256 y RVA local. No se transfieren offsets, costes, frecuencias o certificados entre proyectos ni versiones.', '',
      '## Reproducción y pendientes','',
      'Desde `C:\\Users\\user\\Downloads\\win2000-386-plan`, con `C:\\Users\\user\\AppData\\Local\\Programs\\Python\\Python314\\python.exe`:','',
      '- `dxt_shared_v61.py`: semilla, pruebas de memoria/estado y síntesis conjunta.',
      '- `stack_contracts_v62.py`: 16 regresiones del modelo compartido de pila.',
      '- `dxt_guard_context_v62.py`: candidata contextual y rechazos permanentes.',
      '- `permutation_corpus_v62.py --max-seconds 600`: reanudación del corpus.',
      '- `joint_permutation_costs_v62.py build/run/analyze`: medidas por CPU.',
      '- `dxt_relay_faults_v62.py build/run/analyze --tag <etiqueta>`: usar etiquetas nuevas para conservar capturas.',
      '- `retain_permutation_seeds_v62.py`: originales y alternativas fuera del presupuesto.',
      '- `retry_dxt_windows_v62.py`: preparar/ejecutar sólo la copia desechable detenida.',
      '- `validate_dxt_windows_results_v62.py`: validar datos, no sólo marcadores.',
      '- `test_dxt_v61.py`, `test_dxt_v62.py`: 15 regresiones adicionales; `validate_dxt_guest_v62.py`: ABI compilada. `validate_dxt_final_v62.py` guarda las salidas y hashes de la verificación final.',
      '- `report_dxt_v62.py`: regenerar este informe. El script v61 se conserva como historia, no como generador del informe vigente.', '',
      'No se reconstruye ni modifica ninguna ISO. El checkpoint y los programas están vinculados por hash en los planes/manifiestos. Las copias fallidas retiradas tienen recetas y entradas archivadas; las referencias protegidas permanecen intactas.', '',
      'Los nueve bytes se cuentan una vez por cuerpo compartido. Faltan cierre de observadores de pila/código, referencias y selectores, concurrencia y recuperación contextual de Windows. No se cuenta capacidad futura circular para retirar consumidores. Performance permite fronteras y TF/#DB distintos, pero mantiene estas obligaciones funcionales.']
    (root/'INFORME.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')
    put('DXTMSFT/review-status.json',dict(seed_preserved=True,potential_bytes=9,certified_bytes=0,trampolines_removed=0,original_ROM_cases=100,targeted_relay_ROM_cases=30,targeted_recovery_passed=relay['passed'],permutation_PIT_comparisons=len(costs['rows']),Windows_MM_AB_passed=guest['MM_AB_passed'],Windows_frequency_qualified=guest['frequency_qualified'],integration_approved=False))
    print('Informe v62 regenerado; bytes certificados: 0',flush=True)

if __name__=='__main__':main()
