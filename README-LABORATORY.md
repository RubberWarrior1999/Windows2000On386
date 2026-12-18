# Windows 2000 para 386/486

La documentación consolidada, instrucciones, catálogos de offsets y recuperación de las ISO están en [documentation/maintenance-20261203/README.md](documentation/maintenance-20261203/README.md).

La última ISO es **v43**. Las líneas MOVZX v47 y máximo rendimiento v54/v55 siguen siendo experimentales y no están promovidas. El [historial](documentation/maintenance-20261203/HISTORIAL.md) distingue los cambios del medio de las pruebas de laboratorio.

La continuación [Performance v65](reports/performance-v65/RESULTADO-ES.md) reúne los contratos de CRYPT32, las pruebas privadas de Windows y la matriz de 227 alternativas. Sigue siendo investigación parcial: no representa una nueva ISO ni una integración aprobada de DLL del sistema.

La [investigación v56](reports/constant-fold-v56/RESULTADO-ES.md) añade propagación de constantes, productos de anchura doble, mediciones de cinco CPU y compactación real de funciones. El plegado del producto constante de detección de CPU se rechaza por eliminar el diagnóstico; ninguna variante se incorpora a la ISO.

La limpieza autorizada conserva una ISO y el último disco de prueba de 86Box. Consultar [REGENERACION.md](documentation/maintenance-20261203/REGENERACION.md) antes de ejecutar constructores antiguos o recuperar medios. Los ejecutores y artefactos de QEMU de este proyecto se retiraron.
