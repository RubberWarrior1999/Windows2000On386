"""Separate timing experiment with two active NT5 helper identities."""
from hot import *
import pit
import inspect
def cases():
    rows=[]
    for case,q in enumerate(ld(D/'hot-pairs.json')['pairs']):
        assert all(q[k]==v for k,v in pairs[case].items())
        for mode in ('AA','BB','AB','BA','edge-AB','edge-BA'):
            a,b=mode[-2:];ops={'A':q['old'],'B':q['new']}
            rows.append(dict(family=('CAS-' if case else 'XADD-')+mode,site_RVA=q['site_RVA'],helper_RVA=q['helper_RVA'],return_RVA=q['return_RVA'],old=ops[a],new=ops[b],initial=(9 if case else 1) if 'edge' in mode else (3 if case else 2)))
    return rows
def program(rows):
    bench=pit.bench;bench.ITERATIONS=pit.N;bench.OPERAND_VA=0x80087000
    code,records=bench.program(rows)
    for index,row in enumerate(rows):
        for blk in range(16):
            tag=f'c{index}b{blk}loop:'
            s=code.index(tag);e=code.index('call ',s)
            assert code[s:e].count('mov eax,1;')==1
            seed=f"mov ecx,0x80087000;mov dword ptr [ecx],{row['initial']};mov edx,7;mov ebx,0;mov eax,0xffffffff;mov esi,0x87654321;mov edi,0x10203040;cmp ebx,ebx;"
            if row['family'].startswith('CAS'):seed+='push 3;'
            code=code[:s]+tag+seed+code[e:]
    for row in [rows[0],rows[6]]:
        ret=row['return_RVA'];site=row['site_RVA'];needle=f'mov byte ptr [{ret}],0xc3;'
        assert code.count(needle)==96
        suffix=''.join(f'mov byte ptr [{i}],0x90;' for i in range(site+5,ret))
        if site==0x64250:suffix+=f'mov word ptr [{ret}],0x04c2;mov byte ptr [{ret+2}],0;'
        else:suffix+=needle
        code=code.replace(needle,suffix)
    # Share each exact helper byte string across all 6 paired comparisons.
    head=code[:code.index('blob_0_0:')];storage={}
    import re
    def dedup(m):
        row=rows[int(m.group(1))];blob=row['new' if int(m.group(2)) else 'old']
        if blob not in storage:storage[blob]='hblob'+str(len(storage))
        return 'mov esi,'+storage[blob]+';'
    head,count=re.subn(r'mov esi,blob_(\d+)_(\d+);',dedup,head)
    assert count==192 and len(storage)==4
    code=head+''.join(tag+':.byte '+','.join(str(x) for x in bytes.fromhex(blob))+';' for blob,tag in storage.items())
    return code,records
pit.root=D/'hot-pit-r2';pit.runtime=pit.root/'reports';pit.N=400
pit.cases=cases;pit.program=program
scope='Two guarded helpers at original RVAs in private low memory. XADD initial 2 and 1 with EAX=-1. CompareExchange initial 3 and 9, comparand 3, replacement 7. Same PIT rules as pit/design.json. No OS.'
if __name__=='__main__':
    if sys.argv[1]=='build':
        pit.build();p=pit.root/'design.json';j=ld(p);j['scope']=scope;j['hot_source']=sha(Path(__file__).read_bytes());p.write_text(json.dumps(j,indent=2))
    else:pit.run(sys.argv[1])
