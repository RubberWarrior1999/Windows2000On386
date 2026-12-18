# Infraestructura experimental v27

`adapter.run(windows, checkpoint, search_workers=2, smt_workers=8, benchmark_workers=2)` ejecuta generación, pruebas Z3 y PIT con colas persistentes. El checkpoint debe estar dentro de este proyecto. `adapter.pareto(rows)` conserva contratos incomparables; incluye cobertura Z3 de XP386 v47 y admisión estricta de certificados.

USE16/USE32 y contratos de proyecto independientes. No se transfieren offsets, frecuencias, medidas ni certificados de otro Windows. Modo largo no soportado. Pruebas de hardware y constantes reubicadas/fixups requieren un generador certificado aparte. El núcleo no integra binarios ni modifica ISO. Las ROM se ejecutan en escritorios privados y requieren permiso local para crearlos.

Véase `server2003-heterogeneous-v27/INFORME-v27.md` para límites, comparación y reproducción. Los costes estimados ordenan la búsqueda; solo PIT calibrado alimenta el frente medido. Una prueba local no acredita excepciones, concurrencia ni estabilidad del sistema.
