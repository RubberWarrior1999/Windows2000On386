# Páginas no residentes / Nonresident watched spans

El estado de un evento de control no depende de que sea legible el span vigilado. Registre el PC/bytes de la rama o escritor y, por separado, `before_readable` / `after_readable`. Use bytes nulos para una lectura imposible; nunca ceros inventados. Un observador pasivo no debe provocar un fallo de página del invitado para obtener los bytes.

If initial loaded bytes are unavailable, retain a pending/unreadable layer. A later observed snapshot immediately before target mutation may establish loaded bytes, but must be labeled with that actual phase, not retroactively called an entry-time snapshot. Construct a complete Layers model only when real loaded bytes are available. Unknown writers, faulted or missing snapshots remain certification blockers.

Regression recipe: use an independent ROM with a resident executable selector and a deliberately unreadable watched address. Check that compatible/native control events still appear, their spans are explicitly null, no guest page fault is injected, and readable-span transitions and effective counters remain correct. Qualify the exact executable for each project; this methodology transfers no ROM verdict, frequency or certificate.
