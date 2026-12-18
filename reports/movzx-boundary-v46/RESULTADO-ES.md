# Alternativa MOVZX tomada del trabajo de NT 4

Existe una alternativa concreta para las propuestas 6 y 7 de Windows 2000: un único sitio de MSVCRT.DLL, RVA 0x4117, variante de I386/WIN9XUPG.

```asm
xor   ecx, ecx
movzx ecx, dx       ; sustituye MOV CX,DX en RVA 0x4119
and   ecx, 0x0c00
cmp   ecx, 0x0400   ; continuación original sin cambios
```

Se conserva XOR y AND. Sólo cambian 66 8B CA por 0F B7 CA; las longitudes siguen siendo 2, 3, 6 y 6 bytes. No se ahorran bytes y no se añaden NOP ni saltos.

## Comprobación de estados

Pasaron cuatro consultas SMT sobre todos los registros y flags definidos, una en cada límite. Los productores de flags indefinidos permanecen idénticos con los mismos operandos. Pasaron 2.560 comparaciones nativas, 1.280 con fallos continuos de memoria, capturando el contexto tras cada prefijo. Esta prueba nativa de prefijos no es todavía una ejecución de TF/DRx/#DB en Windows 2000.

La copia nueva depende del XOR precedente: entrar directamente en MOV con la mitad alta de ECX distinta de cero distingue ambas versiones. No hay entradas directas/exportadas/relocadas conocidas en el interior; sigue pendiente la admisión completa de entradas indirectas y referencias sin relocación.

## Tiempo medido

| CPU emulada | Ticks PIT originales | Ticks MOVZX | Ciclos emulados ahorrados por ejecución |
|---|---|---|---|
| am386-dx40 | 25804.5 | 23418.0 | 1.000 |
| intel-dx2-66 | 8953.0 | 8953.0 | 0.000 |
| intel-dx4-100 | 5970.0 | 5970.0 | 0.000 |
| amd-am5x86-133 | 4478.0 | 4478.0 | 0.000 |

Cada CPU tiene 16 muestras alternadas de 80.000 ejecuciones. Se verificaron las firmas de CPU y resultados iguales. El bucle usa EBX, porque el candidato modifica ECX. Son tiempos del intérprete de 86Box 5.2 en RAM, sin Windows y sin BIOS de placa; no son mediciones en hardware físico ni una mejora global de Windows 2000.

## Dictamen

Un candidato viable para preparar integración exclusiva en 386. La misma transformación no se aplica directamente a los dos sitios del kernel ni a la máscara de signo de MSVCRT. Quedan la admisión completa de entradas, la selección de CPU y las pruebas de excepciones/depuración y reanudación dentro de Windows 2000. No se modificaron ISO ni VM existentes.

La primera ejecución de las pruebas de tiempo fue denegada por el sandbox. La primera repetición autorizada usó una copia de 86Box sin ROM auxiliares y no inició la CPU; ambas series fallidas se conservaron. Los resultados válidos son únicamente los de retry2, con la instalación completa de 86Box y cuatro VM de ROM creadas para este ensayo.
