"""Account for every privileged arithmetic site; incomplete != optimized ISO.

The exception shim remains a safety net and user-mode backend. Passing arithmetic
tests alone is not a certificate that every privileged site has been converted.
"""
from pathlib import Path
from datetime import datetime,timezone
import json,hashlib,collections,sys
R=Path(__file__).resolve().parent;O=R/'installer-v27'
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
required={'bswap','xadd','cmpxchg'}
drivers=json.loads((O/'direct-drivers.json').read_text());by_sha={r.get('original_sha256'):r for r in drivers['modules'] if r.get('path')}
rows=[];pending=[]
for name in ('ntoskrnl.exe','ntkrnlmp.exe'):
    path=O/name;m=json.loads(path.with_name(name+'.manifest.json').read_text());assert sha(path)==m['output_sha256']
    kernel=m['direct_privileged_backend'];covered=set()
    for x in kernel['selected']:covered.update(x.get('optimized_instruction_rvas',[x['rva']]))
    original=[x for x in m['items'] if x.get('domain','kernel')=='kernel' and x['op'] in required]
    left=[x for x in original if x['rva'] not in covered]
    rows.append(dict(module=name,sha256=m['output_sha256'],domain='kernel',required=len(original),direct=len(original)-len(left),
                     direct_by_operation=dict(collections.Counter(x['op'] for x in original if x['rva'] in covered)),remaining=len(left)))
    reasons={x['rva']:x['reason'] for x in kernel['excluded']}
    pending.extend(dict(module=name,rva=hex(x['rva']),bytes=x['bytes'],operation=x['op'],reason=reasons.get(x['rva'],'Needs reviewed function-level rewrite')) for x in left)
    if name!='ntoskrnl.exe':continue
    groups=collections.defaultdict(list)
    for x in m['items']:
        if x.get('domain')=='driver' and x['op'] in required:groups[(x['module_name'],x['module']['sha256'])].append(x)
    for (mod,digest),sites in groups.items():
        result=by_sha.get(digest);covered={x['rva'] for x in result['selected']} if result else set()
        reasons={x['rva']:x['reason'] for x in result['excluded']} if result else {}
        left=[x for x in sites if x['rva'] not in covered]
        rows.append(dict(module=mod,original_sha256=digest,sha256=result['sha256'] if result else digest,domain='driver',
                         required=len(sites),direct=len(sites)-len(left),remaining=len(left),
                         direct_by_operation=dict(collections.Counter(x['op'] for x in sites if x['rva'] in covered))))
        pending.extend(dict(module=mod,sha256=digest,rva=hex(x['rva']),bytes=x['bytes'],operation=x['op'],
                            reason=reasons.get(x['rva'],'Original file retained / no safe local detour')) for x in left)
report=dict(utc=datetime.now(timezone.utc).isoformat(),status='COMPLETE' if not pending else 'INCOMPLETE',
            ready_as_fully_direct_optimized_iso=not pending,modules=rows,remaining_sites=pending,
            notes_es=['La selección de familia se hace al arrancar/cargar cada módulo, usando la clasificación de CPU de Windows.',
                      'Los sitios directos no vuelven a consultar la familia ni necesitan #UD en su ruta válida.',
                      'Un operando no admisible restaura ese sitio original y usa el mecanismo anterior para conservar el PC del fallo.',
                      'Los sitios pendientes conservan el manejador anterior; no se anuncian como conversión directa completa.',
                      'ISO v26 y VM conservadas; no hay validación de un arranque completo v27.'],
            notes_en=['CPU family is selected at boot/module entry using Windows CPU classification.',
                      'Direct hot paths do not repeat family detection and do not require #UD for admitted operands.',
                      'A rejected operand restores the original site and retains its original fault PC through the existing backend.',
                      'Unconverted sites retain the previous handler. Complete direct conversion is not claimed.',
                      'v26 ISO and guest disk preserved; a full v27 boot has not been validated.'])
target=R/'reports/iteration27-direct-coverage.json';target.write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(dict(status=report['status'],direct=sum(r['direct'] for r in rows),remaining=len(pending),report=str(target))))
if '--require-complete' in sys.argv and pending:raise SystemExit(2)
