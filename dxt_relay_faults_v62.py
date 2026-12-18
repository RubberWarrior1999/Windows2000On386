"""Faults inside the changed relay, including read-vs-RMW page-fault observers."""
import argparse,inspect,types
import dxt_fault_rom_v61 as base
from dxt_shared_v61 import candidate
from contracts_v61 import OUT,put
from active_helpers_v58 import R,read,sha
import direct_386_backend as d

def setup():
    namespace=dict(base.__dict__);folder=OUT/'DXTMSFT/relay-fault-ROM-v62-r2';namespace['DIRECTORY']=folder;namespace['MODES']=['relay_resident','relay_np','relay_ro']
    def sliced():
        inv,h,im,iat,identity,old,new=candidate();cut=next(i.address-h['start'] for i in d.MD.disasm(new,h['start']) if i.mnemonic=='xchg');local=dict(h,start=h['start']+cut)
        assert old[:cut]==new[:cut]
        return inv,local,im,iat,identity,old[cut:],new[cut:]
    namespace['candidate']=sliced
    namespace['put']=lambda name,value:put(name.replace('DXTMSFT/user-fault-ROM/','DXTMSFT/relay-fault-ROM-v62-r2/'),value)
    source=inspect.getsource(base.build)
    def replace(a,b):
        nonlocal source
        assert source.count(a)==1,(a,source.count(a));source=source.replace(a,b)
    replace("    code=f'''mov ax,16;","    blobs[1]=(0x30000,d.asm('int 0x80',0x30000))\n    code=f'''mov ax,16;")
    replace('mov dword ptr [0x8a000],0xdddddddd;','mov dword ptr [0x8a000],0xdddddddd;mov dword ptr [0x8b000],0x12345678;mov dword ptr [0x8b004],0xad7;mov dword ptr [0x8b008],0x30000;mov dword ptr [0x8b00c],{TARGET};')
    replace("            code+=f'''mov eax,cr3;", "            if mode=='relay_np':code+='and dword ptr [0x5122c],0xfffffffe;'\n            if mode=='relay_ro':code+='and dword ptr [0x5122c],0xfffffffd;'\n            code+=f'''mov eax,cr3;")
    replace('push 0x88ff0;push 0xad7;','push 0x8b000;push 0x283;')
    replace('push 0x1b;push 0x30000;','push 0x1b;push {BASE+h["start"]};')
    replace('mov eax,0x12345678;mov ecx,0x891abcde;','mov eax,0x35000;mov ecx,0x891abcde;')
    replace('or dword ptr [0x51000+eax*4],1;','or dword ptr [0x51000+eax*4],3;')
    exec(compile(source,'v62-relay-fault-builder','exec'),namespace)
    for name in ['summary','run']:
        source=inspect.getsource(getattr(base,name)).replace('win2000-v61-dxt-user-','win2000-v62-dxt-relay-');exec(compile(source,'v62-relay-'+name,'exec'),namespace)
    return types.SimpleNamespace(**namespace)

def analyze(tag):
    from diagnostic_costs_v57 import profiles
    rows=[]
    for profile in profiles():
        path=R/'reports'/('win2000-v62-dxt-relay-'+profile['name']+'-'+tag)/'result.json';r=read(path);assert r['benchmark_marker']=='0x61f0d00d' and r['completed_cases']==6
        by={(c['variant'],c['mode']):c for c in r['cases']};checks=[]
        for mode in ['relay_resident','relay_np','relay_ro']:
            a,b=by[0,mode],by[1,mode];passed=a['status']==b['status']==1 and a['endpoint']==b['endpoint'] and a['target']==b['target']==0x10203047
            if mode!='relay_resident':passed &= len(a['events'])==len(b['events'])==1 and a['events'][0][14]==b['events'][0][14]==0x8b000
            checks.append(dict(mode=mode,transparent_recovery_passed=bool(passed),old_faults=a['events'],new_faults=b['events'],fault_contexts_identical=a['events']==b['events'],old_error=a['events'][0][8] if a['events'] else None,new_error=b['events'][0][8] if b['events'] else None))
        rows.append(dict(CPU=profile['name'],checks=checks,passed=all(x['transparent_recovery_passed'] for x in checks),source=str(path),sha256=sha(path.read_bytes())))
    put('DXTMSFT/relay-fault-results-v62-'+tag+'.json',dict(rows=rows,passed=all(r['passed'] for r in rows),scope='Actual 86Box CPL3 #PF/IRET inside the source-bound changed relay tail; entry represents a stack page evicted/protected after the common prefix. Synthetic transparent pager, not Windows MM.',general_fault_observer_contract_approved=False,certified_bytes=0))
    print('Changed relay fault recovery',[(r['CPU'],r['passed']) for r in rows],flush=True)
    assert all(r['passed'] for r in rows),'Do not qualify incomplete or bypassed relay executions'

if __name__=='__main__':
    from diagnostic_costs_v57 import profiles
    ap=argparse.ArgumentParser();ap.add_argument('action',choices=['build','run','analyze']);ap.add_argument('--cpu',choices=[p['name'] for p in profiles()]);ap.add_argument('--tag',default='r2');a=ap.parse_args()
    if a.action=='run':assert a.cpu,'Explicit valid CPU profile required'
    if a.action=='analyze':analyze(a.tag)
    else:
        module=setup();module.build() if a.action=='build' else module.run(a.cpu,a.tag)
