# SSA compartida v58

Adaptador aditivo. `adapter.engine()` ofrece versiones de registros completos y parciales, y comprobación de redefinición antes de observaciones o excepciones. `adapter.synthesize()` combina MOV/XCHG, expresiones afines, relaciones posteriores a DIV/IDIV y longitudes exactas.

La división original y sus fallos #DE se conservan. Cada propuesta necesita prueba de la ventana completa y un contrato local de imagen/CPU/excepciones. La gramática de codificaciones es USE32; el seguimiento de contenedores parciales sirve para USE16/USE32. No se atribuyen medidas USE32 a USE16 ni se admite modo largo. No contiene offsets, mediciones ni certificados de otro proyecto.
