"""Apply only reviewed additional sites, with full per-driver accounting."""
from pathlib import Path
import sys,json,hashlib,collections
R=Path(__file__).resolve().parent
O=R/'reports/driver-audit-20261010T0940'
inv=json.loads((O/'inventory.json').read_text())['modules'];bysha={m['sha256']:m for m in inv}
review=json.loads((R/'reports/iteration16-context-review.json').read_text())
extra=json.loads((R/'reports/iteration16-context-extra-sys.json').read_text())
decisions=review['decisions']+extra['decisions']
canonical=json.loads((R/'reports/iteration16-canonical-atomics.json').read_text())
for row in decisions:
 # The only prefixed BSWAP is inside the modem's zero-filled data table;
 # recursive traversal from a data-shaped indirect pointer is insufficient.
 if row['module']=='winacpci.sys' and row['rva']==0x413a:
  row.update(accepted=False,reason='Embedded modem data/zero table, not a validated instruction boundary')
 alias=next((a for a in canonical['already_covered_prefix_aliases'] if a['sha256']==row['sha256'] and a['audit_rva']==row['rva']),None)
 if alias:row.update(accepted=False,reason=alias['reason'],canonical_rva=alias['canonical_rva'],canonical_bytes=alias['canonical_bytes'])
for row in canonical['sites']:
 decisions.append(dict(row,accepted=True,reason=None,evidence=row['item']['evidence'],root=row['context'][0]['rva'],relocations=[]))
installed=json.loads((R/'reports/iteration16-installed-driver-accounting.json').read_text())
assert installed['all_installed_pe_drivers_accounted']
dest=R/'expanded/v16-audit';dest.mkdir(exist_ok=True)
catalog=[]
for sha in sorted({r['sha256'] for r in decisions if r['accepted']}):
 m=bysha[sha];raw=Path(m['binary']).read_bytes();assert hashlib.sha256(raw).hexdigest()==sha
 filename=sha[:16]+'-'+m['name'];(dest/filename).write_bytes(raw)
 items=[]
 for r in decisions:
  if not r['accepted'] or r['sha256']!=sha:continue
  assert not r['relocations'],'Relocated instructions require separate guard validation'
  s={k:v for k,v in r['item'].items() if k not in ['needs_context_validation','instruction_relocations','partial_relocation_overlap','needs_relocated_byte_guard']}
  s['evidence']=r['evidence']+'; root '+str(r['root'])
  items.append(s)
 domain='user' if m['name'].endswith('.exe') or m['name']=='csrsrv.dll' else 'driver'
 catalog.append(dict(name=m['name'],sha256=sha,checksum=m['checksum'],image_size=m['image_size'],preferred_base=m['preferred_base'],source_path='v16-audit/'+filename,domain=domain,items=items))
old=json.loads((R/'reports/iteration15-validated-catalog.json').read_text())
afd=[s for m in catalog+old if m['name']=='afd.sys' for s in m['items']]
assert any(s['rva']==0x1166d and s['bytes']=='f00fb111' for s in afd)
assert len({s['rva'] for s in afd})==276,'AFD: 276 real instruction sites; two extra prefix aliases must be resolved separately'
assert sum(a['module']=='afd.sys' for a in canonical['already_covered_prefix_aliases'])==2
for name,data in [('iteration16-validated-catalog.json',catalog)]:
 path=R/'reports'/name;assert not path.exists();path.write_text(json.dumps(data,indent=2))
bykey=collections.defaultdict(list)
for row in decisions:bykey[row['sha256']].append(row)
accounting=[]
for m in inv:
 if not (m['native_subsystem'] or m['name'].endswith('.sys')):continue
 decision=bykey[m['sha256']]
 accounting.append(dict(name=m['name'],sha256=m['sha256'],installed=m['installed'],current_installed=any(x['sha256']==m['sha256'] for x in installed['verified']),new_sites=sum(r['accepted'] for r in decision),decisions=dict(collections.Counter(r['reason'] or 'accepted' for r in decision)),unsupported_candidates=sum(s['unsupported_form'] for s in m['sites'])))
report=dict(modules=len(catalog),sites=sum(len(m['items']) for m in catalog),domains=dict(collections.Counter(m['domain'] for m in catalog)),all_installed_sys_accounted=True,current_installed_sys_pe=installed['installed_sys_pe'],current_installed_native_and_driver_files=installed['pe_driver_files'],AFD_total_sites=len({s['rva'] for s in afd}),AFD_new_fault_included=True,canonical_address_corrections=canonical['canonical_address_corrections'],per_image_accounting=accounting,excluded=[r for r in decisions if not r['accepted']],unsupported_reached=review['unsupported_reached']+extra['unsupported_reached'],unsupported_context_decisions=[dict(module='atmuni.sys',rva=0x30b96,decision='Data table ends in 0F followed by CC padding then 55 8B EC function prologue. Not executable BSWAP ESP; no ESP emulation added.')],scope='All current installed PE drivers and preserved media variants reviewed. Existing v15 coverage retained; independent recursive contexts and compiler-pattern boundary validation admit additional exact sites. No claim for unsupported hardware paths or dynamically generated code.')
(R/'reports/iteration16-catalog-review.json').write_text(json.dumps(report,indent=2))
print(json.dumps({k:v for k,v in report.items() if k not in ['per_image_accounting','excluded','unsupported_reached']},indent=2))
