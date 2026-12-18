# Windows 2000 en 386 · Reloj, perfiles y MDL

Sesión del 12 de diciembre de 2026, hora de Caracas. Sólo lectura de binarios y capturas históricas. Nuevos modelos y pruebas privadas. El coordinador ejecutó el PIT en 86Box. No hubo arranque de Windows ni escritura en imagen desde esta línea.

## Dos candidatos en QueryPerformanceCounter

El prefijo de KERNEL32, RVA 24623h, reserva dos DWORD con PUSH ECX. En 24628h, ESP coincide con EBP−8. LEA EAX,[EBP−8] seguido de PUSH EAX ocupa cuatro bytes. MOV EAX,ESP y PUSH EAX ocupan tres. PUSH ESP ocupa uno. Son alternativas excluyentes. El CALL usa la IAT 7C571364h que en las nueve capturas conduce a 77F8896Ch. El stub NtQueryPerformanceCounter sustituye EAX por 90h antes del INT. QPF usa la misma IAT desde otro prefijo. Una interposición que leyera EAX invalidaría la variante de un byte.

El [banco diferencial](candidate.json) conserva la posición del CALL variando la entrada de las copias privadas. En 128 ternas de estados, una por combinación de siete bits de EFLAGS, las variantes producen idénticos registros antes de INT, ocho accesos de datos DWORD en orden y la misma pila. MOV mantiene EAX incluso al entrar al stub. PUSH ESP cambia EAX en 127 de 128 entradas y en tres de seis ubicaciones con fallo de escritura de pila. No se ha validado la recuperación por Windows. Quedan sin resolver la disposición de la entrada, otras referencias, cobertura de depuración y semántica de las excepciones. El ahorro potencial es uno o tres bytes. Se certifican y reutilizan cero.

| Mediana de ciclos ahorrados en 86Box por operación aislada | Am386 DX-40 | Intel DX2-66 |
|---|---:|---:|
| MOV, orden directo / inverso | 0 / 0 | 0 / 0,047 |
| PUSH, orden directo / inverso | 1,997 / 1,983 | 1,001 / 0,978 |
| Máximo absoluto en A/A y ambos B/B | 0,056 | 0,047 |
| Mínimo de PUSH en ambos órdenes menos el máximo de control | 1,928 | 0,931 |

Se recalcularon las magnitudes de los cuartetos desde los [ticks del coordinador](../timing.json). Las etiquetas y signos provienen del protocolo de ese banco. El [contraste](verification.json) usa cuatro cuartetos por grupo. Sus extremos son empíricos. No hay independencia suficiente para inferir un intervalo de confianza poblacional. MOV queda dentro de los controles. PUSH merece estudiar las excepciones. No se midió la latencia del servicio completo ni se ahorraron ciclos certificados en Windows.

## Trayecto de reloj y límites de exactitud

Se compararon nueve tablas, cada una contra su checkpoint precedente sin duplicar muestras. Se validaron checksums, identidad de las capturas comprimidas y expandidas, ambas ventanas de KERNEL32, la IAT, el stub de NTDLL y los 259 bytes de KeQueryPerformanceCounter en HAL tras 16 reubicaciones HIGHLOW. Se confirmó el periodo 17.892 de la HAL en esos instantes. En seis capturas el último valor QPC de la tabla coincidía con el campo anterior de la HAL y en tres era inferior. No se infiere exclusividad.

| [Registros por carga](timing.json) | Procesos | Lecturas QPC | Comparaciones consecutivas |
|---|---:|---:|---:|
| LCG, runs 13, 15 y 16 | 6 | 72 | 66 |
| GetDateFormatW, run20 | 2 | 1.152 | 1.150 |
| CRT instalada, run22 frío | 1 | 576 | 575 |
| Total | 9 | 1.800 | 1.791 |

Las nueve QPF fueron 1.193.182 Hz. Cero retrocesos y cero empates en los puntos medidos. No se compararon procesos diferentes ni se recuperó el tramo caliente perdido de run22. Las 36 comparaciones de GetTickCount exterior menos el intervalo QPC dieron de −10,514 a +9,510 ms, mediana +0,057 ms. El alcance desigual y la cuantización impiden tratarlas como error absoluto.

En 64 muestras previas de Ring 0 de v63 con lecturas PIT interpuestas, el margen mínimo hasta el borde de la horquilla fue siete ticks. Cinco intervalos fueron de nueve ticks y 59 de diez. El periodo nominal es 838,095 ns por tick. El PIT comparte base con la HAL. La prueba no mide UTC, precisión física, latencia aislada de API ni cambios de periodo ocultos. No hubo recarga visible en esas muestras.

El [modelo ligado a la HAL](hal_model.json) ejecutó 60 casos ordinarios y 13 especiales en Unicorn con puertos simulados. Se ejercitaron recuentos inválidos, reintentos, acarreo, cambio de la mitad alta o baja de la base y reloj sin inicializar. En el tramo normal NEG seguido de ADD produce acarreo exactamente para 1 ≤ cuenta ≤ periodo. ADD y ADC dan la suma modular de 64 bits. Se demostró monotonía si la cuenta desciende en el mismo periodo o la base avanza un periodo completo entre observaciones, sin desbordar. La resta de DWORD bajos es exacta para duraciones inferiores a 2³² ticks, unos 3.600 s. Al añadir exactamente 2³² ticks devolvería cero.

Dos controles negativos impiden quitar relecturas o validaciones. Una recarga no contabilizada puede invertir la comparación. Con periodo 17.892, base 35.784, anterior 35.785, cuenta 17.892 e IF=0 sintéticos, la rama de corrección devuelve 35.783. Con IF=1 y una segunda cuenta de 17.891 devuelve 35.785. No se demostró alcanzabilidad del primer estado en el invitado. No se atribuye una regresión al sistema. Se conservan las rutinas intactas.

## Perfiles de Windows y selección de prioridades

En [hot.json](hot.json) se contrastaron 497 tríos de destino, codificación original y ayudante por captura. Las 50 diferencias de dirección respecto del disco corresponden a HIGHLOW. Se cotejaron PC, bytes y recuentos de entrada por separado. La columna de cada captura contiene sólo visitas al ayudante, no retiros ni llamadas únicas. Los perfiles incluyen desde el arranque hasta el punto de observación.

| RVA y exportación con recorrido directo | v63 | v64 | v64 r2 |
|---|---:|---:|---:|
| 4E8E9 ObfDereferenceObject | 314.934 | 337.885 | 329.997 |
| 64250 InterlockedCompareExchange | 164.120 | 176.131 | 176.131 |
| 8EB47 sin raíz resuelta | 160.544 | 177.104 | 172.625 |
| 8EACE sin raíz resuelta | 157.759 | 174.231 | 169.792 |
| 4E75C ObReferenceObjectByHandle | 106.013 | 114.099 | 111.887 |
| 2D11E KeInsertQueueDpc | 9.766 | 11.076 | 10.815 |
| 1629A ExAllocatePoolWithQuotaTag | 5.115 | 6.004 | 5.736 |
| AAB4B NtReadFile | 725 | 1.260 | 1.260 |
| 3B3D1 MmCreateSection | 118 | 126 | 126 |
| Total de 497 sitios | 1.385.990 | 1.518.798 | 1.486.167 |

El recorrido de 1.201 exportaciones usa 72.525 PC únicos, supone retorno normal de las llamadas, no sigue sus destinos y deja 36 aristas indirectas abiertas. Quedaron 365 sitios sin atribuir. Una raíz estática no demuestra el llamador efectivo. Se observaron 172, 176 y 176 sitios con visitas. V63 usa etiquetas decimales leídas como hexadecimales y satura 48 tablas de contexto. El contador global de aciertos avanza antes de asignar contexto. Se mantuvieron 808 visitas sin contexto individual de ayudante. V64 y r2 no tienen esa saturación. Las dos marcas de HAL INIT no ofrecen espacio permanente.

## Compactación experimental de IoAllocateMdl

Las 27 raíces MDL no alcanzan directamente ningún ayudante del conjunto anterior. No se conoce su frecuencia real. En run20, checkpoint 3, coinciden con el PE las ventanas de IoAllocateMdl 1D698h, 1D73Ch y de IoFreeMdl 1E700h. Win2000 usa índice 2 en los recorridos de listas observados estáticamente. El umbral de 23 páginas corresponde a 28 + 23 × 4 = 120 bytes. Se modeló la capacidad de la solicitud sin atribuir propiedad del objeto ni de la lista.

En la [ventana de 65 bytes](mdl.json) que termina tras TEST EAX,EAX se eliminan AND EDX,FFFh, SHR EAX,12 y ADD EDX,EAX. El cálculo reducido desplaza de una vez la suma de longitud menos uno y desplazamiento. Con 0 < longitud < 2³¹ y desplazamiento < 4.096, el resultado coincide para todo el dominio. El tamaño de 16 bits coincide incluso con longitud cero. Se conservó el orden de accesos en 144 pares Unicorn y coincidieron todos los registros finales y flags definidos en los 128 positivos. En 14 negativos de longitud cero y desplazamiento no nulo cambia EDX. El valor transitorio de EAX en una escritura que fallase también puede diferir. Quedan 54 bytes de código aislado, 11 potenciales, cero certificados. No se midió el coste. Mantener el original.

## Reutilización y reproducción

El informe NT4 del 12 de diciembre documenta dos alternativas de XADD y ocho negativos por alias de pila en la más agresiva. Se aplicó la distinción entre pila final y registros al fallar. Del proyecto XP se verificaron por SHA las tablas de 12 y 6 grupos con A/A y se adoptó la separación entre propiedad MDL y cálculo de capacidad. La disposición primaria y secundaria de XP no se trasladó a NT5.0. Los hashes y rutas se encuentran en verification.json.

Los intentos iniciales del perfil rechazaron las etiquetas de v63, la saturación de contextos y la vista sin reubicar. Se corrigieron por época y evidencia de fuente. La primera prueba MDL falló al colocar la longitud en EBP+8. Se corrigió el banco y se añadió la comprobación explícita de EBP+Ch antes de ejecutar. Son fallos del análisis, sin cambios en el invitado.

Desde esta carpeta ejecutar con Python y la opción -B, por orden, candidate.py, timing.py, hal_model.py, hot.py, mdl.py y verify.py. Los scripts se detienen si el resultado ya guardado difiere. La relectura independiente de los 23 SMT2 confirma 12 UNSAT de propiedades acotadas y 11 SAT de controles. Continuar por la identificación de las dos rutas 8Exxx, la validación de faltas del prefijo QPC y la vivacidad de EDX con longitud cero. No se autoriza integración desde este informe.
