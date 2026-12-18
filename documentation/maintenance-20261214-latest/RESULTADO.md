# Resultado de la limpieza de Windows 2000

Se retiraron seis discos RAW recuperables. Se conserva v67-working y la ISO v43, que ya era la única ISO presente. El disco v67 es una campaña experimental interrumpida. La referencia funcional reparada sigue disponible por CAS.

Archivos retirados

- v62-native-resume — 71bd4ea06c53a3ea1a15dc2a3d25f5565853a21fe7e484c7ee5938adee266ba3
- v64-profile-b1 — 04ec97360ed7e91c868aa4b90000667a76e0113c294ffb7a6d741d7aff1c62f6
- v64-profile-b2 — a02be3d842bd94617db6f34dc22513fce7abe542d5b13e7d452a100dcb7a0274
- v65-consumer-b1 — 5118c1fe46f4102b9f6ab8bb27f3043b3456d4f42cf6afc5dd827da5f5677564
- v65-consumer-b2 — 5a2713afb52df02f08b0691bf62881cd803258614998e9ba5a05b92d64bab8d4
- v65r2-consumer-b2 — e0a86bbe1288b3390dfa2e2fed4c5ae6fdddb1cfc93343896f6f8d1caa2b148c

Bytes lógicos retirados 13593968640. Asignación física NTFS liberada 4552347648 bytes. Espacio libre antes 85964931072 y después 90249097216 bytes. La diferencia de espacio del volumen puede incluir otros proyectos. No se suma el tamaño lógico como ahorro físico.

La verificación reconstruyó por flujo los siete discos y la referencia reparada sin crear RAW adicionales. Se comprobó el respaldo independiente de ISO v43 y los hashes de las doce revisiones comprimidas. Los sidecars de los siete discos y las 29 entradas de la referencia reparada fueron verificados. No se arrancó Windows ni se probó una recuperación escribiendo un RAW completo durante esta limpieza.

Para recuperar seguir [RESTAURAR.md](RESTAURAR.md). El plan y el registro conservan hashes, tamaños y configuración. La ruta DXTMSFT pertenece a la investigación transversal Server 2003 y queda expresamente fuera del banco limpiado.
