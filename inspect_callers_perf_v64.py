"""Map observed Interlocked callers through owned frozen process/module lists."""
import collections,json
from perf_storage_v59 import R,OUT as STORE,sha
from perf_storage_objects_v59 import Memory
from owned_transition_v60 import OwnedMemory
from recover_windows_v57x import FAT16
from portable_arithmetic_proofs_v56 import dependency
OUT=R/'reports/performance-v64/callers'

def main():
    OUT.mkdir(exist_ok=False);folder=R/'reports/performance-v64/profile-workload-r2';case=STORE/'windows/v64-profile-b2';result=json.loads((folder/'result.json').read_text());p=json.loads((folder/'counters.json').read_text());ram=(folder/'guest-ram.bin').read_bytes();pf=(case/'PAGEFILE.raw').read_bytes();root=int(result['CR3'],16);kernel=Memory(ram,root);contexts={};failures=[]
    for proc in result['processes']:
        ep=int(proc['eprocess'],16)
        try:
            cr3=kernel.d(ep+0x18);mem=OwnedMemory(ram,cr3,pf,root,eprocess=ep);head=mem.d(kernel.d(ep+0x1b0)+12)+12;at=mem.d(head);previous=head;modules=[];seen=set()
            while at!=head:
                assert at not in seen and len(seen)<128 and mem.d(at+4)==previous;seen.add(at)
                modules.append(dict(name=mem.name(at+0x2c).lower(),base=mem.d(at+0x18),size=mem.d(at+0x20)));previous=at;at=mem.d(at)
            assert mem.d(head+4)==previous;contexts[cr3]=dict(proc=proc,mem=mem,modules=modules)
        except (ValueError,AssertionError) as exc:failures.append(dict(process=proc['name'],reason=str(exc)))
    fs=FAT16(case/'vm/disk.img');pefile=dependency('pefile');c=dependency('capstone');md=c.Cs(c.CS_ARCH_X86,c.CS_MODE_32);md.detail=True;images={};rows=[]
    try:
        for row in sorted(p['v64']['callers'],key=lambda x:-x['hits']):
            out=dict(row,generation_certified=False);ctx=contexts.get(row['CR3'])
            if ctx:
                out['current_process']=ctx['proc']['name'];out['current_PID']=ctx['proc']['pid'];module=next((m for m in ctx['modules'] if m['base']<=row['caller']<m['base']+m['size']),None)
                if module:
                    out['module']=module;path='/WINNT.1/SYSTEM32/'+module['name'].upper()
                    if path in fs.files:
                        if path not in images:
                            raw=fs.content(path);digest=__import__('hashlib').sha256(raw).hexdigest();assert case.joinpath('result.json').is_file();disk=json.loads((case/'result.json').read_text());assert disk['after'][path]==digest
                            image=OUT/module['name'];image.write_bytes(raw);images[path]=(pefile.PE(data=raw),image,digest)
                        pe,image,digest=images[path];ret=row['caller']-module['base'];out.update(image=str(image),image_SHA256=digest,return_RVA=ret)
                        call=pe.get_data(ret-6,6)
                        if call[:2]==b'\xff\x15':
                            out['IAT_call_RVA']=ret-6;out['IAT_VA_before_relocation']=int.from_bytes(call[2:],'little');out['preceding_16_bytes']=pe.get_data(ret-22,16).hex()
                            try:out['current_live_IAT_target']=ctx['mem'].d(int.from_bytes(call[2:],'little')+module['base']-pe.OPTIONAL_HEADER.ImageBase)
                            except ValueError as exc:out['IAT_unavailable']=str(exc)
                        out['after_call']=[dict(RVA=i.address,bytes=i.bytes.hex(),assembly=i.mnemonic+' '+i.op_str) for i in md.disasm(pe.get_data(ret,40),ret)]
            rows.append(out)
    finally:fs.close()
    report=dict(rows=rows,current_process_mapping_failures=failures,source_counter_SHA256=sha(folder/'counters.json'),all_lifetimes_closed=False,scope='Current frozen process/loader mappings only. Historical rows may refer to retired or reused identities; no all-history attribution certificate.',production_promoted=False)
    (OUT/'result.json').write_text(json.dumps(report,indent=2));print('CALLER_SOURCES',len(images),len(rows));print([(r.get('module',{}).get('name'),hex(r.get('return_RVA',0)),r['hits'],r.get('after_call',[])[:2]) for r in rows[:8]])
if __name__=='__main__':main()
