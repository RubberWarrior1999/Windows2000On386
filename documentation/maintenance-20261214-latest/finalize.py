"""Consolidate deletion receipts and authoritative retention instructions."""
import sys
from pathlib import Path
HERE=Path(__file__).resolve().parent;R=HERE.parents[1];sys.path.insert(0,str(R))
from cleanup_media_v67_latest import *
j=read(S/'result.json');p=plan()
assert j['one_disk_one_ISO'] and len(j['removed'])==6 and not j['deferred']
assert images()==[KEEP]
with zipfile.ZipFile(S/'sidecars.zip') as z:
    assert z.testzip() is None
    for row in p['disks']:
        for s in row['sidecars']:assert hashlib.sha256(z.read(s['name'])).hexdigest()==s['sha']
fallback=read(R/'reports/performance-v67/qualified-working-reference.json')
side=read(fallback['sidecar_replay'])
with zipfile.ZipFile(side['sidecar_archive']) as z:
    assert z.testzip() is None
    for s in side['sidecars']:assert hashlib.sha256(z.read(s['name'])).hexdigest()==s['SHA256']
log=[json.loads(x) for x in (S/'removals.jsonl').read_text().splitlines()]
for row in j['removed']:
    assert len([x for x in log if x['path']==row['path'] and x['SHA256']==row['SHA256']])==2
    assert not Path(row['path']).exists() and sha(row['manifest'])==row['manifest_SHA256']
marker='Actualización de limpieza solicitada el 14 de diciembre de 2026'
note=marker+': conservar como único RAW del banco Windows 2000 el más reciente reports/performance-v59/windows/v67-working/vm/disk.img (c6e3ad80), campaña run22 incompleta, y la ISO v43. Se retiraron seis RAW antiguos después de verificar el contenido completo de sus CAS. Esta decisión sustituye la retención RAW de v62 y v66. La referencia reparada 6bd3e45f y los estados e0a86bbe y 71bd4ea0 siguen recuperables por CAS, con cfg/NVR. Consultar documentation/maintenance-20261214-latest/RESTAURAR.md y plan.json. No ejecutar preparadores históricos contra rutas eliminadas ni recrear medios automáticamente. Evidencia, fuentes, capturas, PAGEFILE.raw, DXTMSFT y otros proyectos conservados.\n'
for target in [R/'AGENTS.md',R/'CURRENT-STATE.md']:
    original=target.read_text(encoding='utf8')
    if marker not in original:
        target.write_text(original+'\n\n'+note,encoding='utf8')
rows='\n'.join('- '+x['case']+' — '+x['SHA256'] for x in j['removed'])
summary='# Resultado de la limpieza de Windows 2000\n\nSe retiraron seis discos RAW recuperables. Se conserva v67-working y la ISO v43, que ya era la única ISO presente. El disco v67 es una campaña experimental interrumpida. La referencia funcional reparada sigue disponible por CAS.\n\nArchivos retirados\n\n'+rows+'\n\nBytes lógicos retirados '+str(j['logical_bytes_removed'])+'. Asignación física NTFS liberada '+str(j['allocated_bytes_of_removed_files'])+' bytes. Espacio libre antes '+str(j['free_before'])+' y después '+str(j['free_after'])+' bytes. La diferencia de espacio del volumen puede incluir otros proyectos. No se suma el tamaño lógico como ahorro físico.\n\nLa verificación reconstruyó por flujo los siete discos y la referencia reparada sin crear RAW adicionales. Se comprobó el respaldo independiente de ISO v43 y los hashes de las doce revisiones comprimidas. Los sidecars de los siete discos y las 29 entradas de la referencia reparada fueron verificados. No se arrancó Windows ni se probó una recuperación escribiendo un RAW completo durante esta limpieza.\n\nPara recuperar seguir [RESTAURAR.md](RESTAURAR.md). El plan y el registro conservan hashes, tamaños y configuración. La ruta DXTMSFT pertenece a la investigación transversal Server 2003 y queda expresamente fuera del banco limpiado.\n'
(S/'RESULTADO.md').write_text(summary,encoding='utf8')
files=[x for x in S.rglob('*') if x.is_file() and x.name!='SHA256SUMS.txt']
files+=[R/'cleanup_media_v67_latest.py',R/'restore_qualified_v67.py',R/'cleanup_media_perf_v62.py',R/'perf_storage_v59.py']
(S/'SHA256SUMS.txt').write_text(''.join(sha(x)+'  '+str(x.relative_to(R))+'\n' for x in sorted(files)),encoding='utf8')
print(json.dumps({k:j[k] for k in ['removed_this_pass','logical_bytes_removed','allocated_bytes_of_removed_files','free_before','free_after','one_disk_one_ISO']},indent=2))

