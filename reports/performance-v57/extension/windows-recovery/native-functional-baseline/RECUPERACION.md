# Punto de control experimental con Explorer

No es una referencia estricta ni una variante promovida. Se observó Explorer
con el modelo WinChip2A233, placa m5ata, 128 MiB y los componentes gráficos
originales. La observación posterior al inicio de sesión fue de 30 segundos;
no acredita todavía pruebas de aplicaciones, estabilidad ni rendimiento 386/486.

## Recuperación

1. Verificar cada SHA-256 de `checkpoint.json`, incluido `disk.img` y 86Box.
2. Crear una carpeta nueva de laboratorio. Copiar `disk.img`, `86box.cfg` y
   `nvr/` a esa carpeta; hacer escribible únicamente la copia del disco.
3. Mantener la configuración completa: WinChip2A233, m5ata, 128 MiB,
   CL-GD5434 ISA, disco IDE primario, geometría 63/16/4390. No conectar ISO.
4. Ejecutar exclusivamente la copia mediante el arnés privado invisible de
   este proyecto. Nunca arrancar el disco de este punto de control directamente.
5. Comparar el arranque con `reports/v57x-recovery-nativegraphics13/result.json`:
   System, smss, csrss, winlogon, services, lsass y Explorer; bugcheck cero.
6. Para cada bisección o A/B, comenzar con otra copia de este mismo estado.
   Registrar los hashes de los componentes sustituidos y todos los resultados.

El núcleo conserva las instrucciones y los datos anteriores, con una
separación experimental de sus secciones de recursos/código/estadísticas.
El reinicio automático por bugcheck está desactivado solo en este laboratorio.
Las referencias estrictas, el disco retenido anterior y las ISO permanecen
fuera de este procedimiento. Las rutas absolutas y hashes están en el manifiesto.
