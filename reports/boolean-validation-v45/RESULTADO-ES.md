# Validación de las siete propuestas booleanas

Las siete propuestas pasan la equivalencia funcional y las pruebas nativas. Corresponden a cuatro sitios únicos. Ninguna queda aprobada para integrar en la ISO con la disposición actual.

| Propuestas | Módulo | RVA | Eliminación redundante | Ahorro teórico |
|---|---|---|---|---|
| 1, 2 | ntoskrnl.exe | `0xCAFB6` | `and eax, 0xffff` | 5 bytes |
| 3, 4 | ntkrnlmp.exe | `0xCF8D4` | `and eax, 0xffff` | 5 bytes |
| 5 | msvcrt.dll | `0x1BED` | `and edi, 0x80000000` | 6 bytes |
| 6, 7 | msvcrt.dll | `0x4117` | `xor ecx, ecx` | 2 bytes |

## Equivalencia y flags

Siete consultas SMT independientes (UNSAT) cubren todos los valores de los ocho registros y los seis flags aritméticos. Los flags indefinidos no se suponen iguales: se incluye la continuación original hasta ADD o CMP cuando hace falta. Las versiones antigua y propuesta usan exactamente los bytes del análisis congelado.

## Ejecución y fallos de memoria

Pasaron 4.480 comparaciones emuladas y 4.480 comparaciones nativas en el Windows anfitrión (8.960 invocaciones nativas). Las nativas incluyen 2.240 comparaciones de excepciones continuas, con todos los registros, EFLAGS y el PC del fallo recuperados de los contextos VEH. Se comprobaron 29 entradas en límites originales de instrucción mediante una disposición de laboratorio que conserva offsets.

La primera prueba continua en Unicorn 2.1.4 mostró una discrepancia de CF (0x286 frente a 0x287). Se conservó la evidencia; las pruebas nativas continuas sí coinciden. Las pruebas emuladas de fallo materializan el estado en el final del bloque antes de inyectar la carga fallida y no se presentan como prueba continua. No se han ejecutado estas modificaciones dentro de Windows 2000 ni en hardware 386. Tampoco se igualan contextos de depuración paso a paso.

## Binarios y referencias

Se verificó por SHA-256 la ISO v43 y cinco copias exactas de los payloads: NTOSKRNL y NTKRNLMP sueltos y dentro de SP4.CAB, y MSVCRT en I386/WIN9XUPG. Se revisaron código alcanzable, ambigüedades, saltos y entradas conocidas, relocaciones, datos PE, páginas y solapamientos con parches existentes. La aprobación funcional de esa MSVCRT no se traslada a otras variantes.

## Dictamen de integración

El ahorro teórico conjunto es de 18 bytes, descontando tres propuestas solapadas. No son bytes libres disponibles. Compactar mueve las instrucciones posteriores; rellenar conserva offsets pero añade instrucciones ejecutadas. Los NOP usados en las pruebas son una herramienta de validación, no una optimización aprobada ni una prueba de mejora de rendimiento.

Para integrar queda por resolver una disposición útil con sus referencias, preservar la ruta original en 486 y superiores mediante la selección de CPU, medir beneficio en 386 y validar la ejecución en Windows 2000. Por ello se conserva la ISO v43: ninguna ISO, binario fuente ni VM fue modificada.

## Reproducción

Desde la carpeta del proyecto, ejecutar en este orden:

```powershell
python validate_boolean_candidates_v45.py
python native_boolean_validation_v45.py
python finalize_boolean_validation_v45.py
```
