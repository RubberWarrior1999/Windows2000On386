# IDIV INT64_MIN / -1 — limitación del instrumental / instrumentation limitation

Registro compartido: `C:\Users\user\Downloads\x86-instrumentation-limitations\registry.json`. Entrada inmutable: `62f1f9d9401fae7f9ab355eed55c725f7235fa81e20a094f42bdd09553aa0e67`.

Con operandos de32 bits, EDX:EAX=80000000:00000000 y ECX=FFFFFFFF,
el cociente matemático es2^63 y no cabe en EAX con signo. El resultado esperado
es #DE vector0. La terminación del anfitrión de Unicorn y una ROM incompleta
son fallos del instrumental, nunca pruebas aprobadas.

Regresión permanente: `C:\Users\user\Downloads\nt4-386-audit\idiv_de_regression_v35.py`. La prueba Z3 usa
división matemática entera; evita confundir el wrap de bvsdiv con el cociente
real. La ROM independiente configura su propia IDT y comprueba vector, EIP,
operandos, pila, continuación IRETD y un control de división válida. Los resultados
solo acreditan los binarios y perfiles efectivamente registrados.

The immutable registry retains historical evidence and exact tool hashes.
Host crashes/timeouts are failures, not successful guest exceptions. Check the
mathematical quotient domain with Z3 and validate the architectural fault using
an independent IDT-based ROM. Keep original division instructions and all #DE
paths when exploiting relations after successful DIV/IDIV. Do not transfer NT4
offsets, costs, source-specific preconditions, integration approval or media.

Las referencias estrictas y las ISO de este proyecto permanecen intactas.
