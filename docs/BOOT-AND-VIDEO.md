# Arranque y vídeo de referencia

El funcionamiento que se debe recuperar y presentar es Windows 2000 arrancando normalmente en el 386, con su animación original, llegada al escritorio y vídeo normal. El usuario confirmó que ese arranque se había conseguido. El proyecto no considera /NOGUIBOOT ni un escritorio forzado a 16 colores requisitos permanentes del 80386.

Actualización del 18 de diciembre de 2026: se verificó Cirrus GD5434 ISA a
800×600 y 16 bits en la copia privada de uso, con la animación original.
El usuario pidió dejarlo como modo predeterminado y conservar instrucciones
para elegir opcionalmente VGA de 16 colores por rendimiento. Esa alternativa
de uso está en [Modos de vídeo](VIDEO-MODES.md); las advertencias históricas
de este documento no prohíben esa selección voluntaria. El
[informe de reparación](CIRRUS-ISA-REPAIR-20261218.md) conserva la medición real,
la primera prueba negativa y los límites de validación.

El archivo conserva campañas de diagnóstico que desactivaron el arranque gráfico, forzaron el controlador básico o usaron modos VGA limitados. Se publican como historial de la investigación. Sus parámetros no deben copiarse como configuración de uso recomendada. Una captura de un banco VGA o una prueba DIB de 16 colores tampoco define el modo de vídeo de la referencia normal.

La revisión de preparación del repositorio encontró estas diferencias

| Registro | Qué acredita | Cómo usarlo |
|---|---|---|
| boot-timer200/RESULTADO-ES.md de v66 | Animación original activa, sin NOGUIBOOT, escritorio observado | Evidencia del arranque gráfico y de la prueba del temporizador |
| activation.json de ese banco | BOOT.INI con BASEVIDEO y SOS | Configuración diagnóstica de ese banco, sin aprobación como perfil de vídeo normal |
| Referencia reparada 6bd3e45f | Reparación, Autochk y validaciones de su campaña | Conservar como referencia de almacenamiento y obligaciones cerradas |
| RAW v67-working, run22 | Campaña experimental interrumpida | No elegirlo por ser el más reciente para distribuir Windows |

El hecho de demostrar la animación no demuestra por sí solo un modo concreto de escritorio ni la instalación de un controlador acelerado. Los informes sobre píxeles o DIB de distintas profundidades son pruebas de API. La publicación no les atribuye una resolución o una profundidad de color del escritorio que no esté registrada.

Para preparar en el futuro un medio de distribución, vincular el checkpoint que arrancó normalmente con su hash, BOOT.INI, kernel, HAL, controlador gráfico y configuración de 86Box. Ese perfil debe conservar animación, Autochk y comprobaciones del sistema, y no imponer NOGUIBOOT, BASEVIDEO ni 16 colores. Verificar arranque frío, Autochk cuando corresponda, escritorio, apagado nativo, reinicio y persistencia antes de anunciar ese medio.

Esta publicación es un archivo de fuentes y evidencia. No incluye un disco ni una ISO de distribución, y no modifica los discos privados del laboratorio. El historial diagnóstico conserva sus bytes y resultados para investigar regresiones.

