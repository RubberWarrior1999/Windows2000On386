"""Read-only replay. From project root run python -B reports/performance-v67/session-30m/audit/audit_ram.py."""
import sys,struct,json,gzip,hashlib,collections
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[3]
sys.path.insert(0,str(ROOT))
sys.dont_write_bytecode=True
from perf_storage_objects_v59 import Memory
from portable_arithmetic_proofs_v56 import dependency
from recover_windows_v57x import FAT16
pefile=dependency('pefile')
BASE=0x80400000
H={}
def digest(b):return hashlib.sha256(b).hexdigest()
def load(name):
    b=(ROOT/name).read_bytes(); H[name]=digest(b)
    return json.loads(b) if name.endswith('.json') else b
def save(name,obj):
    b=(json.dumps(obj,sort_keys=True,indent=1)+'\n').encode()
    p=HERE/name
    if p.exists():assert p.read_bytes()==b,'Divergence; use a fresh audit directory'
    else:p.write_bytes(b)
def pe(b):return pefile.PE(data=b,fast_load=True)
def disk():
    fs=FAT16(ROOT/'reports/performance-v59/windows/v65r2-consumer-b2/vm/disk.img')
    try:
        installed={name:fs.content('/WINNT.1/SYSTEM32/'+name) for name in ('V66KRNL.EXE','NTOSKRNL.EXE','KERNEL32.DLL','NTDLL.DLL','WIN32K.SYS','AUTOCHK.EXE','HAL.DLL')}
    finally:fs.close()
    for name,v in installed.items():H['SYSTEM32/'+name]=digest(v)
    assert digest(installed['V66KRNL.EXE'])=='cbfcd8b7d0d4c2843a875af359810a2b414e4828cb067a34dc09aee3724c1f6c'
    return installed
def getmem(run,number):
    stem=f'reports/performance-v67/original-boot/run{run}/checkpoint-{number}'
    c=load(stem+'.json');g=load(stem+'-RAM.gz')
    assert digest(g)==c['RAM_archive_SHA256'] and c['RAM_roundtrip_verified']
    b=gzip.decompress(g);assert digest(b)==c['RAM_SHA256'] and len(b)==32<<20
    return Memory(b,c['phase']['CR3']),dict(raw_SHA256=digest(b),cp=c['number'],phase=c['phase']['values'][:2],cpu=c['actual_CPU'],emulator=c['emulator_SHA256'])
def prof(trial):
    folder='reports/performance-v64/profile-workload'+('-r2' if trial==2 else '')+'/'
    targets=load(folder+'targets.json');c=load(folder+'counters.json')
    counts={t['id']:t for g in c['groups'] for t in g['targets']}
    assert len(counts)==len(targets)==1496 and all(not g['overflow'] for g in c['groups'])
    hits={};ud=collections.Counter();bybytes=collections.defaultdict(set)
    for t in targets:
        r=counts[t['id']]
        assert r['bytes']==t['bytes'] and r['pc']==t['pc'] and not r['overflow']
        assert sum(ctx['hits'] for ctx in r['contexts'])==r['byte_matches']
        hits[t['kind'],t['RVA']]=(r['byte_matches'],t['bytes'])
    for g in c['groups']:
        for r in g['rows']:
            if r['UD']:
                ud[r['pc']]+=r['UD'];bybytes[r['pc']].add(r['bytes'])
    assert sum(ud.values())==c['v64']['UD_total'] and c['v64']['UD_unattributed']==0
    return hits,ud,bybytes
def optional(m,a,n):
    try:return m.read(a,n)
    except ValueError:return None
def main():
    assert __debug__
    mf=load('installer-v41/ntoskrnl.exe.manifest.json')
    s=mf['direct_privileged_backend']['selected']
    kitems={t['rva']:t for t in mf['items'] if 'domain' not in t}
    before=load('expanded/ntoskrnl.exe');v41=load('installer-v41/ntoskrnl.exe')
    assert digest(before)==mf['config']['sha'] and digest(v41)==mf['output_sha256']
    inst=disk(); active=inst['V66KRNL.EXE']
    images=[pe(b) for b in (before,v41,inst['NTOSKRNL.EXE'],active)]
    for a,t in kitems.items():assert all(p.get_data(a,t['size']).hex()==t['bytes'] for p in images)
    imgs=[p.get_memory_mapped_image() for p in images]
    p=images[-1];mapped=imgs[-1]
    stats=mf['stats_rva'];start=mf['shim_rva'];assert stats==0x39fc00
    # The entire read-only code interval and full helpers must bind, not only entry bytes.
    sections=[(i.Name.rstrip(b'\0').decode(),i.VirtualAddress,i.Misc_VirtualSize) for i in p.sections]
    assert ('.386fix',start,stats-start) in sections
    fix=mapped[start:stats]
    oldfix=imgs[1][start:stats]
    print('fix-v41 delta',sum(a!=b for a,b in zip(fix,oldfix)),flush=True)
    profs=[prof(1),prof(2)]
    blocks=[];covered=set()
    for x in s:
        a=x['rva'];h=x['thunk_rva'];window=bytes.fromhex(x['window_bytes']);helper=bytes.fromhex(x['thunk_bytes'])
        assert mapped[a:a+len(window)]==window and mapped[h:h+len(helper)]==helper
        sites=x.get('optimized_instruction_rvas',[a])
        assert all(i in kitems and i not in covered for i in sites)
        covered.update(sites)
        entries=[]
        for hits,ud,bybytes in profs:
            n,branch=hits['selected_branch',a];k,entry=hits['helper_entry',h]
            assert n==k and helper.startswith(bytes.fromhex(entry))
            assert bytes.fromhex(branch).startswith(b'\xe9'+struct.pack('<i',h-a-5))
            entries.append(n)
        assert profs[0][0]['selected_branch',a][1]==branch
        blocks.append(dict(rva=a,thunk=h,thunk_SHA256=digest(helper),size=len(helper),opcode_rvas=sites,families=[kitems[i]['op'] for i in sites],original=window.hex(),branch=branch,v64_entry_pair=entries,native_exchange=bool(x.get('native_unconditional_exchange')),states={}))
    assert len(covered)==498
    for a in sorted(set(kitems)-covered):
        assert kitems[a]['op']=='invlpg'
        blocks.append(dict(rva=a,original=kitems[a]['bytes'],opcode_rvas=[a],families=['invlpg'],states={}))
    for b in blocks:
        b['v64_UD_per_site']={str(i):[prof[1][BASE+i] for prof in profs] for i in b['opcode_rvas']}
    for z in profs:
        for a in kitems:
            for sig in z[2].get(BASE+a,[]):
                old=kitems[a]['bytes'];assert old.startswith(sig) or sig.startswith(old),(hex(a),sig,old)
    # HIGHLOW rebasing is performed on a PE in process memory only, never on the file.
    rebased=pefile.PE(data=active).get_memory_mapped_image(ImageBase=BASE)
    print('relocated fix delta',sum(a!=b for a,b in zip(fix,rebased[start:stats])),flush=True)
    samples={}
    for run,n in [(13,i) for i in (1,2,3,4)]+[(21,3),(22,4)]:
        name=f'r{run}c{n}';mem,c=getmem(run,n);samples[name]=c
        anchor=mem.read(BASE+0xcf920,12);assert anchor==rebased[0xcf920:0xcf92c]
        loaded=mem.read(BASE+start,stats-start)
        c.update(fix_SHA256=digest(loaded),fix_diff=sum(a!=b for a,b in zip(loaded,rebased[start:stats])),hook_matches=mem.read(BASE+mf['config']['hook'],6)==rebased[mf['config']['hook']:mf['config']['hook']+6])
        c['helpers_matched']=0
        for b in blocks:
            a=b['rva'];ns=len(b['original'])//2
            actual=optional(mem,BASE+a,ns)
            if 'thunk' in b:
                h=b['thunk'];assert digest(loaded[h-start:h-start+b['size']])==b['thunk_SHA256']
                c['helpers_matched']+=1
            if actual is None:state='unavailable'
            elif actual==rebased[a:a+ns]:state='disk_relocated'
            elif 'branch' in b and actual.startswith(bytes.fromhex(b['branch'])):state='branch_prefix'
            else:state='different'
            b['states'][name]=dict(state=state,actual=actual.hex() if actual is not None else None)
        c['summary']=dict(collections.Counter(b['states'][name]['state'] for b in blocks if 'thunk' in b))
        c['invlpg_summary']=dict(collections.Counter(b['states'][name]['state'] for b in blocks if 'thunk' not in b))
        vals=struct.unpack('<12I',mem.read(BASE+stats,48))
        fields={k:v for i,(k,v) in enumerate(zip(mf['stats_fields'],vals)) if i in [0,3,4,5,6,7,8,11]}
        c['stats']=fields;c['balance']=fields['ud_count']-(sum(fields.values())-fields['ud_count'])
        print(name,c['summary'],c['invlpg_summary'],c['fix_diff'],c['balance'],flush=True)
    delta={}
    for i,j in [(1,2),(3,4)]:
        x=samples[f'r13c{i}']['stats'];y=samples[f'r13c{j}']['stats']
        delta[f'r13c{i}_to_c{j}']={k:y[k]-x[k] for k in x}
    save('ram.json',dict(inputs=H,profile_UD_total=[sum(q[1].values()) for q in profs],profile_kernel_catalog_UD=[sum(q[1][BASE+a] for a in kitems) for q in profs],stats_RVA=stats,shim_RVA=start,fix_span=stats-start,fix_SHA256=digest(fix),fix_v41_diff=sum(a!=b for a,b in zip(fix,oldfix)),kernel_catalog=len(kitems),samples=samples,deltas=delta,blocks=blocks))
if __name__=='__main__':main()
