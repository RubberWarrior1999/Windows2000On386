# Estado de Windows2000On386

El 18 de diciembre de 2026 se comprobó el escritorio de la copia privada Am386
DX-40 con Cirrus GD5434 ISA: 800×600, 16 bits y 60 Hz, conservando la animación
original. El modo de color completo queda como predeterminado; por petición
del usuario se ofrece una [alternativa ligera opcional](VIDEO-MODES.md) de
16 colores. El usuario observó mayor lentitud con Cirrus; todavía no hay una
comparación de rendimiento controlada. Véanse la [reparación y sus límites](CIRRUS-ISA-REPAIR-20261218.md).

La investigación de compatibilidad consiguió llegar al escritorio de Windows 2000 en el modelo Am386 DX-40 de 86Box 5.2 con animación de arranque original. La línea de recuperación restauró Autochk y reparó las cadenas FAT. Los informes distinguen arranque frío, reinicio, apagado nativo, persistencia e identidad del kernel. No se presenta el emulador como una prueba de hardware físico.

La referencia de uso es el arranque normal con vídeo normal. Los parámetros NOGUIBOOT, BASEVIDEO y los modos de 16 colores de las campañas antiguas pertenecen a diagnósticos. La alternativa ligera solicitada el 18 de diciembre es una selección voluntaria posterior, documentada por separado. El [registro de arranque y vídeo](BOOT-AND-VIDEO.md) distingue esa evidencia del perfil que se debe elegir para distribuir Windows. El último RAW experimental no es el perfil de distribución.

La ISO histórica más reciente es v43. Las campañas Performance v65, v66 y v67 aportan nuevas pruebas y referencias de disco. No equivalen a nuevas ISO publicadas. Strict y Performance mantienen obligaciones distintas y las mismas garantías de memoria, concurrencia, excepciones e integridad.

| Estado | Identidad | Evidencia |
|---|---|---|
| ISO histórica v43 | b7b54cff46ba4a757c3f65923e67b9084da9a66931fd0697750c20883269493e | documentation/maintenance-20261203 |
| Disco antiguo v66, con un cluster sobrante detectado después | e0a86bbe1288b3390dfa2e2fed4c5ae6fdddb1cfc93343896f6f8d1caa2b148c | reports/performance-v67/qualified-working-reference.json |
| Referencia reparada cualificada | 6bd3e45f15b5b9c783780dcdfd7a22d838772188804f3fbbf405b28485d1fc35 | run07 y manifiesto de referencia |
| Disco experimental más reciente, campaña interrumpida | c6e3ad80ceedc6beda50b472ba9902131463cb8fc48e7d7001699e34ae50c7fb | run22 y documentación de limpieza |

El run13 confirmó una referencia prolongada con animación, persistencia y apagado nativo. El run21 validó funcionalmente una propuesta de CRT en una copia privada del proceso y conservó las DLL del sistema. El run22 perdió su tramo final por reinicios del anfitrión y permanece inconcluso. Las campañas de coste de CRT, CRYPT32 y los restos de división no aprobaron integración global.

La sesión del 12 de diciembre de 2026 auditó 542 sitios del kernel. La unión de evidencia de CFG y actividad histórica cubrió 393. Se comprobó la identidad de 497 auxiliares en seis capturas. La contabilidad distingue entradas de auxiliares, entregas de excepciones y operaciones completadas.

| Candidato de laboratorio | Reducción de código | Ahorro aislado en Am386 |
|---|---|---|
| InterlockedCompareExchange 64250 | 962 a 944 bytes | Aproximadamente 10 ciclos |
| ObfDereferenceObject 4E8E9, variante conservadora | 271 a 266 bytes | Aproximadamente 4 ciclos |
| NtReadFile AAB4B | 287 a 281 bytes | Aproximadamente 8 ciclos |
| Prefijo QPC con PUSH ESP | 4 a 1 bytes | Aproximadamente 2 ciclos, con divergencias de EAX |

Son resultados de bancos aislados de 86Box. Las propuestas conservan obligaciones abiertas de entradas, observación, vida de objetos, fallos, depuración, concurrencia y estabilidad dentro del sistema. La variante QPC tiene contraejemplos de estado excepcional. La compactación WIN32K depende de DF y la MDL tiene un caso de longitud cero pendiente. Ninguna de estas propuestas quedó integrada en Windows.

El informe completo está en [SESSION-W2K-386-30MIN-FINAL.md](../SESSION-W2K-386-30MIN-FINAL.md). Los checkpoints e interrupciones conservan el historial. Las notas de estado antiguas incluyen fechas y obligaciones de su campaña original y deben leerse junto con la documentación posterior.

