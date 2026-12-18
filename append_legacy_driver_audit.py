"""Complete an earlier inventory with the separately extracted SZDD driver.

Reuse the same analyzer definitions/loop through AST selection, without running
the source extractor or touching any VM. Skip already inventoried exact images.
"""
from pathlib import Path
import sys,ast,json,collections
R=Path(__file__).resolve().parent;O=R/'reports'/sys.argv[1]
data=json.loads((O/'inventory.json').read_text());legacy=json.loads((O/'legacy-lz-sources.json').read_text())
source=ast.parse((R/'audit_driver_386_coverage.py').read_text())
# Imports and reusable scanner definitions only; source enumeration is omitted.
defs=[n for n in source.body if isinstance(n,(ast.Import,ast.ImportFrom,ast.FunctionDef))]
loop=next(n for n in source.body if isinstance(n,ast.For) and isinstance(n.target,ast.Tuple) and any(isinstance(x,ast.Name) and x.id=='idx' for x in n.target.elts))
sys.path[:0]=[str(R),str(R.parent/'nt4-386-audit'),str(R.parent/'nt4-386-audit/tools/python'),str(R.parent/'xp486-cpuid/tools/python')]
env={'__file__':str(R/'audit_driver_386_coverage.py'),'R':R,'O':O}
exec(compile(ast.Module(body=defs,type_ignores=[]),'<audit definitions>','exec'),env)
env['builder'].ITERATION=14
env['allmods']={};env['source_errors']=[];env['excluded']=[]
for x in legacy:
 if x.get('subsystem')!=1:continue
 key=(x['name'],x['sha256'])
 if any(m['name']==key[0] and m['sha256']==key[1] for m in data['modules']):continue
 env['add'](Path(x['binary']).read_bytes(),x['source'],x['name'],True)
manifest=json.loads((R/'installer-v14/ntoskrnl.exe.manifest.json').read_text());covered=collections.defaultdict(list)
for x in manifest['items']:
 if x.get('domain')=='driver':covered[(x['module_name'].lower(),x['rva'],x['bytes'])].append(x)
loaded=json.loads((R/'reports/v14-security-20261010T0647/analysis.json').read_text())['loaded_modules']
cs=env['capstone'];md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True;md.skipdata=True;one=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);one.detail=True
env.update({'covered':covered,'loaded_names':{x['name'].lower() for x in loaded},'md':md,'one':one,'records':[],'faults':{('afd.sys',0x125e6)},'ops':{'xadd','cmpxchg','bswap','cmpxchg8b','invlpg','invd','wbinvd','cpuid','rdmsr','wrmsr','rdtsc','rdpmc','sysenter','sysexit','fcomi','fcomip','fucomi','fucomip','ud2'},'groups':{env[n] for n in ['X86_GRP_MMX','X86_GRP_SSE1','X86_GRP_SSE2','X86_GRP_SSE3','X86_GRP_SSSE3','X86_GRP_SSE41','X86_GRP_SSE42']}})
exec(compile(ast.Module(body=[loop],type_ignores=[]),'<same driver analyzer>','exec'),env)
assert not env['source_errors'],env['source_errors']
data['modules']+=env['records'];s=data['summary'];mods=data['modules']
s.update({'unique_images':len(mods),'images_with_candidates':sum(bool(m['sites']) for m in mods),'sites':sum(len(m['sites']) for m in mods),'op_counts':dict(collections.Counter(x['op'] for m in mods for x in m['sites'])),'coverage_counts':dict(collections.Counter(x['v14_coverage'] for m in mods for x in m['sites'])),'evidence_counts':dict(collections.Counter(x['evidence'] for m in mods for x in m['sites'])),'uncovered_supported_reached':sum(m['uncovered_supported_reached'] for m in mods),'legacy_szdd_verified':legacy})
(O/'inventory.json').write_text(json.dumps(data,indent=2),encoding='utf-8');(O/'summary.json').write_text(json.dumps(s,indent=2),encoding='utf-8')
print(json.dumps({'legacy_added':[(x['name'],x['counts']) for x in env['records']],'total':len(mods)},indent=2))
