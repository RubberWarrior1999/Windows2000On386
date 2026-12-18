# IDIV INT64_MIN / -1 — limitación del instrumental / instrumentation limitation

Registro compartido: `C:\Users\user\Downloads\x86-instrumentation-limitations\registry.json`. Entrada inmutable: `6caffc76cb6c159723333675077e7f34b6215a638ba7ba6049232c27607feac8`.

Con operandos de 32 bits, EDX:EAX=80000000:00000000 y ECX=FFFFFFFF,
el cociente matemático es 2^63 y no cabe en EAX con signo. El resultado esperado
es #DE vector 0. La terminación del anfitrión de Unicorn y una ROM incompleta
son fallos del instrumental, nunca pruebas aprobadas.

Regresión permanente: `C:\Users\user\Downloads\nt4-386-audit\idiv_de_regression_v35.py`. La prueba Z3 usa
división matemática entera; evita confundir el wrap de bvsdiv con el cociente
real. La ROM independiente configura su propia IDT y comprueba vector, EIP,
operandos, pila, continuación IRETD y un control de división válida. Los resultados
solo acreditan los binarios y perfiles efectivamente registrados.

Los controles negativos permanentes están en `C:\Users\user\Downloads\nt4-386-audit\test_idiv_regression_v35.py`.
Para repetir la ROM sin sobrescribir evidencia, seleccionar NT4_DE_ENGINE=private
y una etiqueta NT4_DE_RUN_TAG inédita. Instrucciones completas en
`C:\Users\user\Downloads\nt4-386-audit\superopt-v35\INFORME-ES.md` y `C:\Users\user\Downloads\nt4-386-audit\superopt-v35\REPORT-EN.md`. Cinco perfiles de una compilación
de 86Box no equivalen a cinco implementaciones independientes.

The immutable registry retains historical evidence and exact tool hashes.
Host crashes/timeouts are failures, not successful guest exceptions. Check the
mathematical quotient domain with Z3 and validate the architectural fault using
an independent IDT-based ROM. Keep original division instructions and all #DE
paths when exploiting relations after successful DIV/IDIV. Do not transfer NT4
offsets, costs, source-specific preconditions, integration approval or media.

Las referencias estrictas y las ISO de este proyecto permanecen intactas.
