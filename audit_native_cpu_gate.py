"""Verify existing CPU-family guards without rebuilding or changing the guest."""
from pathlib import Path
from datetime import datetime,timezone
import sys,json,hashlib,struct,io
R=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'xp486-cpuid/tools/python'),str(R.parent/'nt4-386-audit'),str(R)]
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from unicorn import Uc,UC_HOOK_CODE
from inspect_installed_boot import FAT16
stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
OUT=R/'reports'/('native-cpu-gate-'+stamp);OUT.mkdir(exist_ok=False)
sha=lambda b:hashlib.sha256(b).hexdigest()
sys.argv=[str(R/'test_kernel_386.py'),'--iteration=19']
g={'__file__':str(R/'test_kernel_386.py')}
prefix=(R/'test_kernel_386.py').read_text().split('results=[]')[0]
assert "4 if guard=='cpu' else 3" in prefix
prefix=prefix.replace("4 if guard=='cpu' else 3","AUDIT_FAMILY if guard=='cpu' else 3")
exec(compile(prefix,'existing-shim-test-definitions','exec'),g)
created=[];cpuid=[0]
def tracked_uc(*args,**kwargs):
    u=Uc(*args,**kwargs);created.append(u)
    def trace(cpu,addr,size,_):
        if size==2 and bytes(cpu.mem_read(addr,size))==b'\x0f\xa2':
            cpuid[0]+=1;raise AssertionError('Unnecessary CPUID reached')
    u.hook_add(UC_HOOK_CODE,trace);return u
g['Uc']=tracked_uc
rows=[];kernels=[]
for name in ('ntoskrnl.exe','ntkrnlmp.exe'):
    m=json.loads((R/'installer-v19'/(name+'.manifest.json')).read_text())
    raw=(R/'installer-v19'/name).read_bytes();assert sha(raw)==m['output_sha256']
    p=pefile.PE(data=raw);ex={s.name.decode():s.address for s in p.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
    selected={}
    for x in m['items']:selected.setdefault((x.get('domain','kernel'),x['op']),x)
    for family in (4,5,6,15,16,255):
        g['AUDIT_FAMILY']=family
        for item in selected.values():
            for seed in range(4):
                created.clear();g['trial'](m,raw,ex,item,seed,'cpu')
                u=created[0]
                counts={k:struct.unpack('<I',u.mem_read(g['BASE']+m['stats_rva']+m['stats_fields'].index(k)*4,4))[0] for k in ('xadd','cmpxchg','bswap','invlpg','cmpxchg8b')}
                assert not any(counts.values()),counts
                rows.append({'kernel':name,'family':family,'domain':item.get('domain','kernel'),'op':item['op'],'rva':hex(item['rva']),'emulations':counts,'native_path':True,'passed':True})
    # Positive controls keep the 386 route alive, with native CPU differential checks.
    for item in selected.values():
        for seed in range(4):
            created.clear();g['trial'](m,raw,ex,item,seed)
            rows.append({'kernel':name,'family':3,'domain':item.get('domain','kernel'),'op':item['op'],'rva':hex(item['rva']),'positive_386_control':True,'passed':True})
    instructions=list(Cs(CS_ARCH_X86,CS_MODE_32).disasm(p.get_data(m['shim_rva'],100),m['shim_rva']))
    gate=next(i for i in instructions if i.bytes==bytes.fromhex('64803d3801000003'))
    branch=next(i for i in instructions if i.address==gate.address+gate.size)
    assert branch.mnemonic in ('jne','jnz')
    kernels.append({'name':name,'sha256':sha(raw),'family_guard_rva':hex(gate.address),'family_guard_bytes':gate.bytes.hex(),'guard_instruction':gate.mnemonic+' '+gate.op_str,'native_branch':branch.mnemonic+' '+branch.op_str,'source_manifest':str(R/'installer-v19'/(name+'.manifest.json'))})

# Exercise the exact COW wrapper on later families; its native manager is mocked
# by the existing ABI test, and must be invoked only once (no extra COW action).
c={'__file__':str(R/'test_cow_v10.py')}
prefix=(R/'test_cow_v10.py').read_text().split('results=[]')[0]
assert "4 if case=='cpu' else 3" in prefix
prefix=prefix.replace("4 if case=='cpu' else 3","AUDIT_FAMILY if case=='cpu' else 3")
exec(compile(prefix,'existing-cow-test-definitions','exec'),c)
cow=[]
for name in ('ntoskrnl.exe','ntkrnlmp.exe'):
    for family in (4,5,6,15,16,255):
        c['AUDIT_FAMILY']=family
        for mode in (0,1):
            for seed in range(4):
                c['trial'](name,mode,'cpu',seed)
                cow.append({'kernel':name,'family':family,'mode':mode,'seed':seed,'extra_cow_call':False,'passed':True})
    for mode in (0,1):
        c['trial'](name,mode,'cow',0)
        cow.append({'kernel':name,'family':3,'mode':mode,'positive_386_control':True,'passed':True})

# Execute existing CR4 component tests without their historical report writer.
cr={'__file__':str(R/'test_cr4_diagnostics.py')}
code=(R/'test_cr4_diagnostics.py').read_text()
assert "for family in (3,4,5,6):" in code
code=code.replace('for family in (3,4,5,6):','for family in (3,4,5,6,15,16):')
code=code.split("(R/f'reports/iteration{N}-cr4-tests.json')")[0]
exec(compile(code,'existing-cr4-tests-without-report-overwrite','exec'),cr)

disk=R/'vm/windows2000-386-v26/windows2000-v26-2gb.img'
fs=FAT16(disk)
try:
    kernel_paths=[p for p in fs.files if p.endswith('/SYSTEM32/NTOSKRNL.EXE')]
    assert len(kernel_paths)==1,kernel_paths
    installed_path=kernel_paths[0];installed=fs.content(installed_path)
finally:fs.close()
installed_sha=sha(installed)
installed_matches=[]
for n in range(3,20):
    path=R/f'installer-v{n}/ntoskrnl.exe.manifest.json'
    if path.exists():
        m=json.loads(path.read_text())
        if m['output_sha256']==installed_sha:installed_matches.append((n,m))
assert installed_matches,'Installed kernel has no exact preserved manifest; stop instead of assuming identity'
current=[]
if installed_sha!=kernels[0]['sha256']:
    n,m=installed_matches[-1];p=pefile.PE(data=installed)
    ex={s.name.decode():s.address for s in p.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
    selected={}
    for x in m['items']:selected.setdefault((x.get('domain','kernel'),x['op']),x)
    for family in (4,5,6,15,16,255):
        g['AUDIT_FAMILY']=family
        for item in selected.values():
            for seed in range(4):
                created.clear();g['trial'](m,installed,ex,item,seed,'cpu')
                current.append({'kernel':'installed ntoskrnl.exe','sha256':installed_sha,'manifest_iteration':n,'family':family,'domain':item.get('domain','kernel'),'op':item['op'],'rva':hex(item['rva']),'native_path':True,'passed':True})
else:current=rows.copy()
iso=R.parent/'Windows 2000 - 386 installer v26 experimental.iso'
iso_status={'path':str(iso),'exists':iso.exists(),'verified_in_this_audit':False}
if iso.exists():
    import pycdlib,tempfile,subprocess
    with iso.open('rb') as f:iso_sha=hashlib.file_digest(f,'sha256').hexdigest()
    expected=json.loads((R/'reports/iteration26-summary.json').read_text())['iso_sha256']
    assert iso_sha==expected
    iso_status.update(sha256=iso_sha,verified_in_this_audit=True,method='Exact full ISO hash matches recorded v26 manifest')
report={'utc':datetime.now(timezone.utc).isoformat(),'status':'PASS','result':'Documented v26 kernels and exact currently installed kernel already exclude family 4 and later from 386 emulation; no binary change needed for that behavior',
 'kernels':kernels,'shim_cases':len(rows),'cow_cases':len(cow),'cr4_cases':sum(x['cases'] for x in cr['results']),
 'installed_kernel_cases':len(current),
 'total_cases':len(rows)+len(cow)+sum(x['cases'] for x in cr['results'])+(len(current) if installed_sha!=kernels[0]['sha256'] else 0),
 'cpuid_executed_in_shim_cases':cpuid[0],'cpuid_required':False,'detection':'Verified Windows KPCR CpuType at FS:0x138',
 'installed_disk':str(disk),'installed_kernel_path':installed_path,'installed_kernel_sha256':installed_sha,'installed_manifest_iterations':[n for n,_ in installed_matches],'installed_kernel_matches_audited_v19':installed_sha==kernels[0]['sha256'],'iso':iso_status,
 'guest_modified':False,'binary_modified':False,'vm_started':False,
 'limits':['Offline component tests, not full boots on every CPU.','CPU-family values supplied to the audited Windows guard; no fabricated physical-CPU validation.','The 200ms animation and CX8 feature-based LSASRV heap policy are separate from 386 opcode emulation.','CPUID is absent on early 486; raw unguarded CPUID would introduce a new invalid instruction.'],
 'reference':'https://cdrdv2-public.intel.com/868140/253666-089-sdm-vol-2a.pdf'}
for name,data in [('report.json',report),('shim-cases.json',rows),('cow-cases.json',cow),('cr4-cases.json',cr['results']),('installed-kernel-cases.json',current)]:
    (OUT/name).write_text(json.dumps(data,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(report,report_dir=str(OUT)),indent=2))
