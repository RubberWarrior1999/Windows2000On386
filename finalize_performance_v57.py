"""Publish final component/research evidence, without changing source references or media."""
import copy,csv,io
from pathlib import Path
import performance_v57 as p
import select_performance_profile_v57 as gate

TESTS=['arithmetic-component-tests.json','profile-binding-tests.json','profile-gate-tests.json','diagnostic-tests.json',
 'arithmetic-faults/tests.json','diagnostic-faults/tests.json','arithmetic-costs/results.json','diagnostic-costs/results.json',
 'generic-method-tests.json','generic-audit-regressions/tests.json','permutation-method-tests.json','permutation-audit-regressions/tests.json',
 'permutation-costs-USE16/results.json','permutation-costs-USE32/results.json','portable-pilot-validation.json']

def table(headers,rows):
    return '| '+' | '.join(headers)+' |\n| '+' | '.join(['---']*len(headers))+' |\n'+''.join('| '+' | '.join(str(v) for v in row)+' |\n' for row in rows)

def main():
    for name in TESTS:assert p.read(p.O/name)['status'].startswith('PASS'),name
    transfer=p.read(p.O/'generic-transfer.json')
    for row in transfer['projects']:
        path=Path(row['directory'])/'pack-validation.json';check=p.read(path);assert check['status']=='PASS' and len(check['files'])==13
        for source in check['files']:assert p.sha(source['path'])==source['sha256']==p.sha(p.R/source['filename'])
        row.update(validation=str(path),validation_sha256=p.sha(path),status='PASS_GENERIC_METHODS_AND_REGRESSIONS')
    transfer.update(status='PASS_METHODS_TRANSFERRED_AND_LOCALLY_VALIDATED',projects_validated=8,portable_source_files_per_project=13,
        read_only_pilots=str(p.O/'portable-pilot-validation.json'),local_binary_integrations=0,certified_or_reused_bytes=0)
    p.dump(p.O/'generic-transfer.json',transfer)
    profiles=p.read(p.O/'experimental-profiles.json')
    evidence=[dict(path=str(p.O/name),sha256=p.sha(p.O/name)) for name in TESTS]
    for row in profiles['profiles']:
        row.update(status='INTEGRATED_EXPERIMENTAL_COMPONENTS_VALIDATED_NOT_PROMOTED',extends='Preserved v55 experimental component set and v43 media lineage; all unlisted components inherit their preserved versions',
            unrelated_v56_MSVCRT_compaction_included=False,installation_boot_desktop_applications_concurrency_and_long_stability_certified=False,
            component_validation=evidence,automatic_guest_hardware_detection=False,production_promoted=False)
        for variant in row['kernel32']:variant['status']='INTEGRATED_EXPERIMENTAL_COMPONENT_VALIDATED_NOT_PROMOTED'
        folder=p.R/'installer-v57-performance-lab/profiles'/row['name'];p.dump(folder/'profile.json',row)
        for kernel in row['kernels']:
            path=folder/(kernel['name']+'.manifest.json');manifest=p.read(path);manifest['v57_kernel32_variants']=row['kernel32'];p.dump(path,manifest)
    profiles.update(status='INTEGRATED_EXPERIMENTAL_COMPONENTS_VALIDATED_NOT_PROMOTED',validation=evidence,Windows_stability_certified=False,ISO_changes=0,production_promoted=False)
    p.dump(p.O/'experimental-profiles.json',profiles)
    config=dict(machine='asus386',cpu_family='am386dx',cpu_speed='40000000',cpu_multi='1',cpu_use_dynarec='0')
    selection=gate.choose('skip-test',gate.QUALIFIED_SHA,config);manifest=p.R/'installer-v57-performance-lab/profiles'/selection['selected']/'profile.json'
    selection.update(profile_manifest=str(manifest),profile_manifest_sha256=p.sha(manifest));p.dump(p.O/'qualified-selection.json',selection)
    arithmetic=p.read(p.O/'arithmetic-components.json');diag=p.read(p.O/'diagnostic-variants.json');costs=p.read(p.O/'arithmetic-costs/results.json');dc=p.read(p.O/'diagnostic-costs/results.json')
    proof=p.read(p.O/'remainder-chain-proofs.json');methods=p.read(p.O/'generic-method-tests.json');permutations=p.read(p.O/'permutation-method-tests.json')
    pilots=p.read(p.O/'portable-pilot-validation.json');local=p.read(p.O/'permutation-pilot-Windows2000-kernel.json');presence=p.read(p.O/'cross-project-MUL-presence.json')
    sites=[]
    for item in arithmetic['kernels']:
        sites.append(dict(module=item['module'],rva=item['rva'],source_sha256=item['source_sha256'],old=item['old'],new=item['new'],
            old_bytes=item['old_bytes'],new_bytes=item['new_bytes'],status='EXPERIMENTAL_COMPONENT_INTEGRATED',CPU_profiles=profiles['profiles'][0]['target_CPUs']))
    for item in arithmetic['kernel32']:
        for change in item['changes']:
            matching=next(x for x in proof['candidates'] if x['name']==change['name'])
            for site in matching['source_sites']:
                if site['source_sha256']==item['source_sha256']:
                    sites.append(dict(module='kernel32.dll',rva=site['rva'],source_sha256=item['source_sha256'],old=matching['old'],new=matching['new'],
                        old_bytes=matching['bytes'],new_bytes=matching['bytes'],status='EXPERIMENTAL_COMPONENT_INTEGRATED',CPU_profiles=profiles['profiles'][0]['target_CPUs']))
    catalog=dict(revision=57,status='EXPERIMENTAL_COMPONENTS_INTEGRATED_RESEARCH_METHODS_VALIDATED_NOT_PROMOTED',sites=sites,experimental_profiles=profiles,
        arithmetic_source_evidence=str(p.O/'arithmetic-components.json'),diagnostic_variants=diag,diagnostic_costs=str(p.O/'diagnostic-costs/results.json'),
        generic_methods=dict(report=str(p.O/'generic-method-tests.json'),permutation_report=str(p.O/'permutation-method-tests.json'),pilots=pilots,transfer=transfer,
            global_optimality_proved=False,engine_exclusions=methods['engine_exclusions']),
        permutation_cost_reports=[str(p.O/f'permutation-costs-USE{mode}/results.json') for mode in [16,32]],
        local_space=dict(report=str(p.O/'permutation-pilot-Windows2000-kernel.json'),certified_free_bytes=0,reused_bytes=0,file_size_reduction=0,
            rejected_wide_relayout=str(p.O/'kernel28-wide-relayout-rejected.json'),previous_compaction_preserved=True),
        validation=evidence,strict_reference_preserved=True,active_ISO_unchanged=True,active_disk_unchanged=True,ISO_changes=0,QEMU_used=False,
        Windows_stability_certified=False,production_promoted=False)
    p.dump(p.O/'catalog-final.json',catalog)
    fields=['module','rva','source_sha256','old','new','old_bytes','new_bytes','status']
    with (p.O/'catalog-final.csv').open('w',newline='',encoding='utf-8-sig') as stream:
        writer=csv.DictWriter(stream,fieldnames=fields,extrasaction='ignore');writer.writeheader();writer.writerows(sites)
    front_rows=[]
    for mode in [16,32]:
        for front in p.read(p.O/f'permutation-costs-USE{mode}/results.json')['Pareto']:
            for point in front['points']:front_rows.append(dict(cpu=front['cpu'],mode=mode,family=front['family'],kind=point['kind'],bytes=point['bytes'],model_cycles=point['cycles'],hex=point['hex'],on_front=point in front['front']))
    with (p.O/'permutation-pareto.csv').open('w',newline='',encoding='utf-8-sig') as stream:
        writer=csv.DictWriter(stream,fieldnames=list(front_rows[0]));writer.writeheader();writer.writerows(front_rows)
    text='''# Windows 2000 v57 — componentes experimentales y métodos genéricos

Estado: componentes experimentales integrados en un directorio independiente;
no promovidos, instalados ni incorporados a una ISO. La referencia estricta,
v54/v55/v56, la ISO activa v43 y el único disco retenido se conservan. Los
perfiles superiores o desconocidos usan los componentes de origen conservados.
Las pruebas de ROM se ejecutaron en escritorios privados nunca activados.

## Multiplicaciones por −10, −100 y 28

Los cambios conservan el tamaño total de cada ventana. No añaden NOP, salto,
selector por operación, acceso a memoria ni crecimiento de archivo. Los RVA son
locales y solo válidos para los SHA que figuran en el catálogo.

'''
    text+=table(['Módulo','RVA','Bytes originales','Bytes nuevos','Tamaño'],[(x['module'],hex(x['rva']),x['old'],x['new'],x['old_bytes']) for x in sites])
    text+='''
−10: `SUB EDX,EBX; LEA EBX,[EBX+EDX]; SUB EAX,1; CMP EAX,8`.
−100: `MOV ECX,EDX; SUB ECX,EBX; LEA EBX,[EDX+disp8(0)]; CMP EAX,3`.
Ambas reutilizan la relación SSA del DIV anterior, que se conserva con sus
#DE. No se supone un ECX arbitrario constante ni se heredan hechos de un
camino aislado. El caso100 incluye prueba del marco de pila y de no alias del
STOSD intermedio para DF=0/1. El cero explícito de LEA permite ocupar10bytes.

28: `LEA ESI,[EDI+EDI−1]; MOV [EBP−14h],ESI; IMUL ESI,EDI,28;
LEA EAX,[ESI+ESI−28]; XCHG EAX,ESI; CMP ESI,EAX`.
Un producto alimenta dos salidas. El XCHG96h ocupa un byte. El CMP final conserva
su RVA15CB8h; cambia la dirección interna del spill y EAX muerto en ese punto,
pero no su dirección efectiva, anchura ni valor. El reintento del fallo y el
estado completo final pasan. Esto pertenece a Performance Edition, no a la
referencia de pasos de depuración idénticos.

Z3 demuestra todos los256bits GPR y los seis flags aritméticos finales.
Las precondiciones son satisfacibles; los ensayos UNKNOWN no se aceptan.
Hay10.328 pares independientes de programas (20.656 ejecuciones),128 reintentos
de spill en el emulador de componentes y150 casos de fallos/depuración reales
en cinco modelos86Box. Los ayudantes atómicos se conservan byte a byte.
WIN32K recibe pares checksum/complemento y las tres cadenas FLTMGR las nuevas
identidades; sus rutas nativas, UP/SMP y rechazos se verifican por separado.

'''
    text+=table(['CPU/modelo','−10 ciclos ahorrados','−100','Dos productos por28'],[(cpu,*[f"{next(r['cycles_saved'] for r in costs['results'] if r['cpu']==cpu and r['family']==family):.3f}" for family in ['kernel32-negative10','kernel32-negative100','kernel-twice28-shared-equal-size']]) for cpu in profiles['profiles'][0]['target_CPUs']])
    text+='''
Son diferencias PIT del modelo86Box, con el contexto DIV y spill incluidos.
No son ciclos medidos en silicio ni una mejora de escritorio Windows.
Las alternativas conservadas y tolerancias están en
[costes aritméticos y Pareto](arithmetic-costs/results.json).

## Diagnóstico MUL y perfiles especializados

La fuente local86Box5.2, commit3b43627f38f8a5a5d9faa5a2640820d9be8b4663,
usa el producto unsigned64 del anfitrión para F7/MUL32 con direcciones16/32 y no contiene el
defecto histórico por stepping en la ruta comprobada. El ejecutable exacto
tiene SHA3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9.
Se comprobó versión/tag y se ensayó su resultado; no se afirma un rebuild
bit a bit del ejecutable. El selector solo admite ese binario, intérprete y
cinco configuraciones verificadas. D1 no es una identificación suficiente de
hardware físico ni se usa como autorización. Es selección offline del host,
no detección automática dentro de Windows.

La explicación histórica de las65.536 repeticiones y de la identificación
pre-CPUID se apoya en [Geoff Chappell](https://geoffchappell.com/studies/windows/km/cpu/precpuid.htm).
Solo se exceptúa esta rutina concreta bajo el perfil especializado solicitado.
Otros diagnósticos, la referencia estricta y hardware desconocido la conservan.

'''
    text+=table(['Núcleo','Entrada externa','Entrada MUL interna'],[(x['module'],hex(x['outer_rva']),hex(x['inner_rva'])) for x in diag['sites']])
    text+='''
Las entradas interiores se auditan por código alcanzable y referencias tipadas;
el plegado del bloque interno de15bytes no se aprueba como sustitución genérica
con ECX desconocido. Aquí es una excepción diagnóstica especializada, con la
rutina completa y el resultado esperado por su llamador como contrato.

'''
    text+=table(['Variante','Iteraciones MUL normales','Cobertura perdida','Coste Am386/modelo'],[
        ['Original',65536,'Ninguna',f"{next(r['measured_model_cycles'] for r in dc['results'] if r['cpu']=='am386-dx40' and r['variant']=='original'):.2f}"],
        ['single-MUL',1,'Fallos posteriores a la primera multiplicación',f"{next(r['measured_model_cycles'] for r in dc['results'] if r['cpu']=='am386-dx40' and r['variant']=='single-MUL'):.2f}"],
        ['precomputed',0,'Toda comprobación del multiplicador; mantiene el bucle',f"{next(r['measured_model_cycles'] for r in dc['results'] if r['cpu']=='am386-dx40' and r['variant']=='precomputed'):.2f}"],
        ['skip-test',0,'Toda la prueba',f"{next(r['measured_model_cycles'] for r in dc['results'] if r['cpu']=='am386-dx40' and r['variant']=='skip-test'):.2f}"]])
    text+='''
Medición de rutina completa CALL/RET/bucle con PIT extendido por IRQ0; el caso
original supera un wrap y lo verifica. El coste incluye instrumental común.
El ahorro es de inicialización, no de rendimiento sostenido del escritorio;
CPU con CPUID pueden no recorrer normalmente esta ruta. Las96 ejecuciones
completas, regresiones de fallos sintéticos tardíos y120 pruebas de contextos
de ROM conservan la ABI, pila viva y resultado normal del llamador.
skip-test cambia las escrituras históricas bajo ESP; no se declaran vivas.
Su cola original de33bytes no se certifica libre: se conserva el interno
por posibles entradas independientes. No se reutiliza ningún byte aquí.

Se encontró la misma secuencia de46bytes en dos núcleos NT4, cuatro XP y cuatro
Server2003; Win98SE tiene dos pruebas16bits relacionadas con ABI diferente.
Los subconjuntos locales ME/FE sin coincidencia no prueban ausencia en todo el
sistema. FE no dispone aquí del núcleo VMM completo. No se modificó otro
proyecto ni se trasladó la excepción. Véase
[presencia y offsets locales](cross-project-MUL-presence.json) y
[fuente exacta del emulador](emulator-MUL-source.json).

## Permutaciones, múltiples salidas y memoria

El generador representa el mapa destino→origen como ciclos disjuntos.
Compara rotaciones MOV con temporal, estrellas XCHG, uso reversible del
acumulador y combinaciones híbridas.90h+reg es de un byte con AX en USE16 y
EAX en USE32;87/mod3 y66h cuando es necesario son variantes distintas.
Se conservan los16bits altos de los registros parciales y se excluye ESP
sin modelo específico de pila. exact_bytes permite filtrar la longitud de
ventana y el sintetizador afín busca directamente tamaños exactos sin relleno.
El presupuesto de enumeración no demuestra óptimo global.

992 ejecuciones decodificadas y24 consultas SMT comprueban ciclos de3/4
registros, ciclos disjuntos y ambas anchuras en ambos modos. El sintetizador
descubre por sí mismo el programa de8bytes IMUL/LEA/XCHG96h que comparte el
producto28. Los45 SMT genéricos incluyen cuatro contraejemplos SAT esperados,
252 codificaciones XCHG,575 divisiones y352 programas sintetizados ejecutados.

Se comparan TODOS los accesos: dirección efectiva y lineal, segmento, anchura,
valor y registros vivos. Las regresiones permanentes de EAX rechazan tanto
lecturas como escrituras incorrectas aunque EAX quede restaurado; también
el segundo acceso, segmentos distintos, wrap16 y estado vivo del fallo con
dirección idéntica. Permisos, COW, MMIO, atomicidad, concurrencia y reanudación
necesitan además las pruebas locales reales; el modelo simbólico no los exime.

## Pareto USE16/USE32

Se midieron MOV con temporal, cadenas XCHG cortas/ModR/M y formas híbridas
para dos ciclos representativos. Hay20 frentes (dos familias×cincoCPU×dos
modos),70 pares medidos incluidos diez controles. USE16 usa realmente CS.D=0
y AX sin prefijo; ambas alternativas pagan el mismo CALL lejano y RETF32.
Sus tiempos incluyen ese instrumental, que se detalla en el manifiesto ROM.
No se atribuye el coste de USE32 a USE16. No se ha medido cada permutación
enumerada ni se afirma que estos microcasos sean perfiles de frecuencia reales.

Ejemplo USE32, ciclo con EAX: MOV requiere8bytes, XCHG compacto2bytes.
En Am386 el modelo ahorra unos2ciclos por ciclo; en los cuatro486 MOV es unos
2ciclos más rápido y XCHG se conserva por tamaño. Se guardan ambas opciones
en Pareto para esos486. Ningún coste se hereda por otra CPU o proyecto.

- [USE16, medidas y frentes](permutation-costs-USE16/results.json)
- [USE32, medidas y frentes](permutation-costs-USE32/results.json)
- [Pareto CSV](permutation-pareto.csv)
- [Pruebas de ciclos y accesos](permutation-method-tests.json)

## DIV/IDIV, SSA y #DE

Tras una división n=d*q+r, se buscan productos ±d*q, dividendos reconstruidos
y residuos repetidos; se conservan las versiones SSA originales de d y n.
Las demostraciones cubren8→16,16→32 y32→64, dividendos negativos, extensión
con signo de r en IDIV y extensión con ceros en DIV, productos de anchura doble,
AL/AH y contenedores completos AX/DX y EAX/EDX. MUL implícito invalida q/r;
CDQ conserva EAX pese a metadatos imprecisos del desensamblador.

DIV/IDIV se mantienen con sus excepciones por cero y overflow; no se eliminan
#DE ni se comparan flags indefinidos como si fueran definidos. Hay14 regresiones
#DE ejecutadas. Limitación abierta: Unicorn termina su proceso ante IDIV32
−2^63/−1; ese caso exige #DE y se registra como exclusión, no como PASS.
No hay integración nueva de IDIV que dependa de ese ensayo incompleto. La
excepción del diagnóstico MUL no exime esta ni otras pruebas de CPU.

## Espacio local, pilotos y traslado

El piloto del núcleo Windows2000 cubre226.699 instrucciones alcanzadas desde
raíces conocidas;152 sitios de desvío condicional verificados corresponden a
104 funciones. No encontró una ventana MOV/XCHG compactable con los requisitos
locales del generador. El recorrido tiene57 transferencias indirectas sin
cierre: no equivale a cobertura de todas las entradas posibles. Se distinguen
JMP estático, activación condicional del opcode original y operación atómica
nativa sin prueba de trampolín. Se mantiene el rechazo de la relocalización
amplia por seis referencias no tipadas. Compactaciones anteriores siguen
conservadas; ninguna tiene aquí un consumidor atómico certificado.

Resultado real de este trabajo: cero bytes certificados libres o reutilizados,
cero trampolines eliminados y cero reducción de archivo/memoria. Las ventanas
aritméticas ocupan exactamente su tamaño anterior.

'''
    text+=table(['Piloto local','DIV/IDIV','Descubrimientos DIV','Permutaciones'],[(x['project'],x['divisions'],x['division_discoveries'],x['permutation_discoveries']) for x in pilots['pilots']])
    text+='''
Los834 DIV/IDIV y las cuatro ventanas de permutación son descubrimientos de
solo lectura, con cierre de entradas, liveness, excepciones y costes aún
pendientes en cada sitio. No se importaron offsets ni certificados. Después
de validar estos pilotos se instalaron13 archivos genéricos en ocho directorios
research/div-xchg-v57 de NT4, XP386, XP486, dos líneas Server2003 y Win98FE/SE/ME.
Cada copia ejecutó sus cuatro grupos de regresión. No cambió ningún binario
del sistema de esos proyectos. Los adaptadores PE/NE invalidan constantes
reubicadas/fixups; W3/W4/LE comprimidos requieren otro adaptador local.

- [Pilotos de solo lectura](portable-pilot-validation.json)
- [Traslado y validación de ocho copias](generic-transfer.json)
- [Prioridad local de desvíos](permutation-pilot-Windows2000-kernel.json)

## Reproducción y obligaciones pendientes

Los fuentes y sus dependencias quedan congelados en source-snapshot.zip con
SHA por archivo. No se reconstruye automáticamente ningún medio retirado.
Para repetir un grupo, ejecutar sus scripts *_v57.py desde la raíz del proyecto;
los scripts *_costs_v57.py admiten build, el nombre de CPU y summarize; las ROM
de fallos admiten build, CPU y summarize. Las configuraciones y ROM exactas
están en cada subdirectorio con sus resultados. permutation_costs_v57.py añade
el argumento16/32. Los lanzadores usan escritorios privados invisibles.

build_arithmetic_components_v57.py y build_performance_profiles_v57.py
reconstruyen los componentes separados; test_arithmetic_components_v57.py,
test_performance_bindings_v57.py y test_performance_gate_v57.py verifican código
y selección. finalize_performance_v57.py publica el catálogo y
verify_performance_v57.py comprueba integridad. Ninguno escribe la ISO activa.
La selección offline puede repetirse con select_performance_profile_v57.py;
su salida es un plan de componentes, no instalación ni modificación de medios.

La guía existente de [regeneración de ISO](../../documentation/maintenance-20261203/REGENERACION.md)
restaura las revisiones conservadas en el paquete verificado. No confundir esa
regeneración histórica con una ISOv57, que no se ha generado ni promovido.

Faltan instalación, arranque con base Windows funcional, escritorio, aplicaciones,
concurrencia/COW del sistema completo y estabilidad prolongada. La base previa
fallaba cargando SYSTEM incluso restaurando originales, antes de cargar las DLL
candidatas; no se usa ese fallo para atribuir una regresión al nuevo código.
Algunos modelos486 no entregan el breakpoint de ejecución configurado; ese límite
del motor se registra y no acredita depuración en486 físico. Las ROM y pruebas
de componentes no sustituyen estas obligaciones. La promoción queda bloqueada
por evidencia pendiente, sin cambiar referencias ni el medio activo.

[Catálogo JSON](catalog-final.json) · [CSV de instrucciones y offsets](catalog-final.csv) ·
[Perfiles de componentes](experimental-profiles.json) · [Verificación final](verification.json)
'''
    (p.O/'RESULTADO-ES.md').write_text(text,encoding='utf-8')
    print('V57 FINAL CATALOG/DOCUMENTATION WRITTEN',len(sites),'source-bound arithmetic sites;8 portable packs validated')
if __name__=='__main__':main()
