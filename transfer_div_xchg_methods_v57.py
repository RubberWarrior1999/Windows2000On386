"""Transfer methods/tests only; other projects receive no patch authorization."""
from pathlib import Path
import performance_v57 as p
PROJECTS=['nt4-386-audit','xp386-port','xp486-cpuid','server2003-superopt-v22','server2003-hybrid-superopt-v25',
    'win98fe-386-audit','win98se-386-audit','winme-386-audit']
FILES=['portable_div_xchg_v57.py','portable_register_model_v57.py','portable_div_xchg_tests_v57.py','portable_division_audit_v57.py',
    'test_portable_division_audit_v57.py','arithmetic_knownbits_v56.py','portable_arithmetic_proofs_v56.py','portable_constant_audit_v56.py',
    'portable_permutations_v57.py','portable_observers_v57.py','portable_permutation_tests_v57.py',
    'portable_permutation_audit_v57.py','test_portable_permutation_audit_v57.py']
DOCUMENT='''# Métodos genéricos DIV/IDIV y XCHG — investigación v57

Este paquete de investigación es independiente. No importa offsets, costes,
perfiles de CPU ni permisos para modificar el parche, la ISO o un disco local.
No abrevia ninguna prueba diagnóstica de este proyecto.

## Contratos de división

Después de una DIV/IDIV que terminó correctamente, n=d*q+r permite sustituir
productos por d o −d, reconstrucciones de n y recálculos de r. La división
original se conserva, incluidas división por cero y desbordamiento del cociente
(#DE). Se usan las versiones SSA originales de d y n; AL/AH, AX/DX y EAX/EDX
pueden haberlas sobrescrito. No reutilizar el divisor de IDIV AH después de
que AH se convirtió en residuo. Las mitades altas no se suponen cero.

En DIV se extiende r con ceros; en IDIV con signo. El producto de anchura doble
requiere comprobar también la interpretación signed/unsigned del MUL/IMUL
posterior y la disponibilidad del dividendo completo. Las pruebas abarcan
8→16,16→32 y32→64 y conservan los contenedores completos de registros parciales.
Los flags indefinidos de DIV no se comparan como si tuvieran valores definidos.

## Síntesis y tamaño exacto

portable_div_xchg_v57.py enumera expresiones y permutaciones de múltiples
salidas mediante MOV, LEA/ModR/M/SIB, ADD, SUB, NEG, SHL, IMUL y XCHG entre
registros. En USE32, XCHG EAX,reg admite90h+reg, de un byte;87/mod3 es otra
codificación.90h consigo mismo se excluye como NOP.66h solo se usa cuando el
tamaño del operando lo requiere. No se genera XCHG con memoria ni se atribuye
su atomicidad a un intercambio de registros. ESP no es un temporal permitido
sin un modelo específico de pila y excepciones.

La búsqueda exige exact_bytes y conserva codificaciones equivalentes útiles
para alcanzar esa longitud sin relleno ejecutado. Tiene presupuestos; no prueba
optimalidad global. Cada programa encontrado necesita su propia prueba de
registros completos, flags vivos, entradas y rendimiento. El modelo simbólico
independiente decodifica los bytes emitidos; Unicorn comprueba su ejecución.
Nunca se heredan costes de Windows2000 o de otro procesador.

## Memoria y reanudación

Un XCHG o la eliminación de MOV puede cambiar temporalmente EAX. Solo puede
aceptarse ante un acceso de memoria si la dirección, segmento, anchura, valor,
permisos y todos los estados vivos son equivalentes, y si la instrucción
puede reintentarse correctamente. checkpoint_gate verifica la parte de
registros/liveness; exige además la prueba final y una prueba de fallos real.
No autoriza cambiar COW, atomicidad, concurrencia, MMIO ni orden de memoria.
Se conserva un contraejemplo SAT: restaurar registros después de escribir a
través de otro EAX deja la memoria diferente.

## Búsqueda local y validación

```powershell
python research/div-xchg-v57/portable_div_xchg_tests_v57.py --output research/div-xchg-v57/validation.json
python research/div-xchg-v57/test_portable_division_audit_v57.py --output research/div-xchg-v57/audit-regressions
python research/div-xchg-v57/portable_division_audit_v57.py RUTA_BINARIO --output research/div-xchg-v57/native-pilot.json
```

El auditor PE32/NE usa entradas y CFG conocidos. Los fixups del cargador NE y
las reubicaciones PE invalidan hechos. Las pruebas incluyen rechazo de una
constante importada NE y de un inmediato HIGHLOW, y clobbers implícitos de MUL.
El análisis posterior a DIV está limitado a16 instrucciones y1.000 estados,
sin seguir aristas hacia atrás. Los divisores dinámicos, alias de8 bits y
restantes entradas desconocidas se documentan como pendientes. Un resultado
de descubrimiento no es una prueba en todos los caminos ni una integración.
W3/W4/LE necesitan un adaptador local consciente del cargador y no se toman
como PE32 o NE.

Limitación comprobada del motor Unicorn incluido: IDIV32 con dividendo−2^63 y
divisor−1 termina el proceso del motor en vez de entregar un resultado de
instrucción comprobable. Esa entrada debe producir #DE y se registra como
exclusión, nunca como PASS del caso ni como motivo para suprimir la división.
Se conservan575 ejecuciones de división y los demás casos #DE; una aplicación
local de IDIV necesita completar esta regresión en un motor independiente o
hardware. El PASS del paquete tiene este alcance explícito.

## Diagnóstico MUL de los primeros386

La técnica de abreviación solo puede investigarse tras identificar exactamente
la rutina local, su ABI, sus entradas, las observaciones del llamador y la
compatibilidad del hardware/emulador. Una identificación D1 no acredita por sí
sola ausencia de defectos. Conservar la referencia estricta y el diagnóstico
original en perfiles no verificados. Ninguna excepción de Windows2000 se
traslada aquí: la pérdida diagnóstica y cualquier integración exigen evidencia
y autorización locales específicas. Esto tampoco exime otros tests de CPU.
'''
def main():
    pilot=p.read(p.O/'portable-pilot-validation.json');assert pilot['status']=='PASS' and pilot['read_only']
    rows=[]
    for name in PROJECTS:
        dest=p.R.parent/name/'research/div-xchg-v57';dest.mkdir(parents=True,exist_ok=True);files=[]
        prior=p.read(dest/'provenance.json') if (dest/'provenance.json').exists() else {'files':[]}
        previous={x['filename']:x['sha256'] for x in prior['files']}
        for filename in FILES:
            data=(p.R/filename).read_bytes();target=dest/filename
            if target.exists() and target.read_bytes()!=data:
                assert p.sha(target)==previous.get(filename),'Do not overwrite local method changes'
            target.write_bytes(data)
            files.append(dict(filename=filename,path=str(target),sha256=p.sha(target)))
        (dest/'METHODS-ES.md').write_text(DOCUMENT+EXPANSION,encoding='utf-8')
        row=dict(project=name,directory=str(dest),files=files,source_offsets_imported=False,CPU_costs_imported=False,
            diagnostic_exception_imported=False,integration_permissions_transferred=False,existing_patch_modified=False,active_media_modified=False)
        p.dump(dest/'provenance.json',row);rows.append(row)
    p.dump(p.O/'generic-transfer.json',dict(status='METHODS_INSTALLED_PENDING_LOCAL_CHECKS',projects=rows,authority='Explicit user request for generic method/test transfer',
        original_references_preserved=True,other_project_integrations=0))
    print('V57 GENERIC METHODS TRANSFERRED',len(rows),'projects;no offsets, costs or permissions inherited')
EXPANSION='''

## Ciclos USE16/USE32, alternativas y Pareto

portable_permutations_v57.py representa el mapa destino→origen como ciclos
disjuntos. Enumera estrellas XCHG, rotaciones MOV con temporal muerto y formas
híbridas. Incluye90h+reg con AX en USE16 y EAX en USE32; el prefijo66h solo se
emite al cruzar anchuras. Los contenedores superiores de16bits siguen vivos.
Se excluye ESP de las permutaciones sin un modelo de pila. Un temporal muerto
necesita prueba local antes de cualquier lectura, acceso o punto observable.
La enumeración tiene presupuesto y no demuestra óptimo global.

pareto() exige costes locales reales: no acepta None como medida de velocidad.
Los resultados USE16/USE32 de Windows2000 no se copian aquí. Es necesario medir
otra vez las secuencias completas, dependencias, contexto y CPU de este proyecto.

portable_observers_v57.py compara todos los eventos de lectura/escritura:
segmento, anchura de acceso/dirección, dirección lineal, valor y registros vivos.
Incluye memoria simbólica por bytes y contenedores completos. Las regresiones
SAT de EAX abarcan lectura, escritura, segundo acceso, segmento, truncamiento
de dirección y registro vivo en un fallo aunque la dirección coincida. Un
contraejemplo SAT es un rechazo esperado; nunca una demostración de equivalencia.
Este modelo no sustituye permisos/COW/MMIO, reintento real ni concurrencia.

```powershell
python research/div-xchg-v57/portable_permutation_tests_v57.py --output research/div-xchg-v57/permutation-validation.json
python research/div-xchg-v57/test_portable_permutation_audit_v57.py --output research/div-xchg-v57/permutation-audit-regressions
python research/div-xchg-v57/portable_permutation_audit_v57.py RUTA_BINARIO --output research/div-xchg-v57/permutation-pilot.json
```

El auditor prioriza funciones con desvíos atómicos solo cuando un manifiesto
local coincide con el SHA del binario. Distingue activación condicional del
opcode original, JMP estático comprobado y mero contexto con XADD/CMPXCHG nativo.
No importa el manifiesto Windows2000. Sus ventanas y ahorros son descubrimientos:
cero bytes certificados/reutilizados hasta cerrar entradas, reubicaciones,
observaciones, excepciones y medidas. Las funciones compartidas/indirectas no
se consideran cerradas por un recorrido CFG parcial.
'''
if __name__=='__main__':main()
