"""PIT for whole synthetic register sequences; no kernel/RAS timing inference."""
import inspect,json,sys
from perf_storage_v59 import R,sha
from recover_windows_v57x import NT4
import constant_costs_v56 as c
BATCH=int(sys.argv[sys.argv.index('--batch')+1]) if '--batch' in sys.argv else 0
ROOT=R/'reports/performance-v61'/('PIT-batch-'+str(BATCH))
def all_pairs():
    templates=json.loads((R/'reports/performance-v60/forward-roll-r2/result.json').read_text())['LEA_synthesis'];rows=[('LEA-'+str(n),r['original'],r['alternative'],0x8d5,'Synthetic affine calculation; all six arithmetic flags dead; complete GPR outputs') for n,r in enumerate(templates)]
    extra=[('TEST-CMP','cmp eax,0','test eax,eax',0x10,'AF dead; other five arithmetic flags live'),('zero-XOR-SUB','sub eax,eax','xor eax,eax',0x10,'AF dead'),('NEG-context','not eax;inc eax;cmp ebx,esi','neg eax;cmp ebx,esi',0,'Actual common CMP redefines all six flags'),('rotate-context','rol eax,1;rol eax,1;cmp ebx,esi','rol eax,2;cmp ebx,esi',0,'Actual common CMP redefines flags'),('permutation-context','mov edx,eax;mov eax,ecx;mov ecx,edx;mov edx,esi','xchg eax,ecx;mov edx,esi',0,'Actual common MOV kills temporary EDX; MOV/XCHG preserve flags'),('INC-context','add eax,1','inc eax',1,'CF dead'),('DEC-context','sub eax,1','dec eax',1,'CF dead'),('boolean-context','not eax;not eax;cmp ebx,esi','cmp ebx,esi',0,'All GPRs and defined final flags'),('CLOCK_CONTROL','mov eax,edx;add eax,edx;sub eax,edx','mov eax,edx;add eax,edx;sub eax,edx',0,'Paired identity control')]
    import direct_386_backend as d
    rows += [(name,d.asm(a,0).hex(),d.asm(b,0).hex(),mask,contract) for name,a,b,mask,contract in extra]
    return [dict(id=i,family=n,old=a,new=b,original_bytes=len(bytes.fromhex(a)),new_bytes=len(bytes.fromhex(b)),dead_EFLAGS_mask=mask,contract=contract,production_promoted=False) for i,(n,a,b,mask,contract) in enumerate(rows)]
def pairs():
    if BATCH==4:
        candidates=[s for p in (R/'reports/performance-v61/synthesis-r2').glob('*.json') for s in json.loads(p.read_text()).get('sites',[]) if s['RVA']==0x3636e]
        assert candidates;site=candidates[0];assert sha(site['source'])==site['image_SHA256'];alt=max(site['result']['alternatives'],key=lambda a:a['bytes_saved']);assert alt['proof']['proved']
        row=dict(id=0,family='REAL-KERNEL32-3636E',old=site['original'],new=alt['new'],original_bytes=len(bytes.fromhex(site['original'])),new_bytes=len(bytes.fromhex(alt['new'])),dead_EFLAGS_mask=0,contract='Exact source-bound seven-instruction register run; all eight GPR and six defined arithmetic flags equal at endpoint; entries/fetch/async obligations open',source_image_SHA256=site['image_SHA256'],source_RVA=site['RVA'],production_promoted=False)
        return [row,dict(all_pairs()[-1],id=1)]
    rows=all_pairs();selected=rows[BATCH*6:BATCH*6+6]+[rows[-1]];assert 0<=BATCH<4
    return [dict(row,id=n) for n,row in enumerate(selected)]
def configure():
    c.OUT=ROOT;c.pairs=pairs;c.UNROLL=1;c.ITERATIONS=1000
    for name in ['run','summarize']:
        source=inspect.getsource(getattr(c,name)).replace('win2000-constant-v56-costs-','perf-v61-synthesis-b'+str(BATCH)+'-')
        if name=='summarize':
            needle="            assert len({json.dumps(r['full_endpoint'],sort_keys=True) for r in records})==1,(profile['name'],form['family'],'All-register/flag endpoint discrepancy')"
            replacement="""            endpoints=[]
            for r in records:
                e=dict(r['full_endpoint']);e['EFLAGS']=hex(int(e['EFLAGS'],16)&~form['dead_EFLAGS_mask']);endpoints.append(json.dumps(e,sort_keys=True))
            assert len(set(endpoints))==1,(profile['name'],form['family'],'Contract endpoint discrepancy')"""
            assert needle in source;source=source.replace(needle,replacement)
        exec(compile(source,'v61-paired-PIT-'+name,'exec'),c.__dict__)
    return c
def main():
    m=configure();action=sys.argv[1]
    if action=='build':
        assert not ROOT.exists();m.build();(ROOT/'contract.json').write_text(json.dumps(dict(kind='Synthetic register sequences with full preparation/context included in each form',Ring=0,IF=0,exact_emulator_SHA256=sha(NT4/'emulator52/86Box.exe'),full_helpers=False,RAS=False,dynamic_frequency=False,corpus_sites_measured=False,source_SHA256=sha(__file__)),indent=2))
    elif action=='summarize':m.summarize()
    else:m.run(action)
if __name__=='__main__':main()
