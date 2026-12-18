# Preparación de la publicación

Se publican 69679 archivos de texto de investigación, 5946 en sus rutas y 63669 dentro de 64 lotes ZIP, más 64 informes comprimidos por contenido. El manifiesto verifica tamaños y SHA-256 de cada entrada. Se omitieron 88 candidatos que requerían otra revisión de formato. Los campos omitted_text_candidates y redactions documentan las decisiones.

La demostración aritmética portable pasó 37 comprobaciones desde esta copia. La revisión de sintaxis histórica se guarda en evidence/historical-syntax-review.json y conserva los fallos de las fuentes originales. Las herramientas nuevas de verificación pasan la revisión sintáctica. El repositorio no acredita una ejecución nueva de los bancos con Windows.

La publicación se preparó en una copia independiente del laboratorio. Los scripts y reportes mantienen las rutas y huellas de origen para investigación. Los hashes de origen y publicados coinciden salvo transformaciones documentadas. No se distribuyen los medios ni el archivo privado de bloques.

El material reconstruido desde un ZIP o gzip puede usar la misma ruta del laboratorio. Si hace falta recuperar entradas comprimidas antes de ejecutar un banco, consultar el manifiesto y usar tools/verify_publication.py --materialize con la ruta exacta.
