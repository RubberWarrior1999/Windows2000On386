# Investigación compartida v26

`adapter.py` ofrece propuestas de registros parciales, presupuesto adaptativo y búsqueda progresiva. `optimize` usa los cuatro perfiles y checkpoints persistentes; `budget` admite propuestas de otros generadores. Los originales y las semillas permanentes se conservan fuera del presupuesto nuevo.

USE16 y USE32 se verifican por separado. Se rechazan modo largo, pruebas de hardware y constantes afectadas por reubicaciones/fixups sin un contrato adicional. Las pruebas locales no certifican entradas indirectas, excepciones, concurrencia ni integración. No se modifican binarios, ISO ni los optimizadores anteriores.
