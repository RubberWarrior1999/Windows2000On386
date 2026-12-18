"""Kill/use check on ordinary successors of both versions."""
from hot import *
def audit(q,k):
    h=q['helper_RVA'];ins=list(md.disasm(bytes.fromhex(q[k]),h))
    lookup={i.address:i for i in ins};edges={}
    for i in ins:
        edges[i.address]=[]
        if i.mnemonic.startswith('j'):edges[i.address].append(i.operands[0].imm)
        if i.mnemonic!='jmp':edges[i.address].append(i.address+i.size)
    data=[]
    for w in q['rewrites']:
        target=int(w['rva'],16)
        if k=='new':
            target-=sum((len(t['before'])-len(t['after']))//2 for t in q['rewrites'] if int(t['rva'],16)<int(w['rva'],16))
        raw=bytes.fromhex(w['before' if k=='old' else 'after'])
        assert bytes.fromhex(q[k])[target-h:target-h+len(raw)]==raw
        interior=[(s,d) for s,ds in edges.items() for d in ds if target<d<target+len(raw) and not target<=s<target+len(raw)]
        assert not interior
        start=target+len(raw)
        cmp=lookup[start];assert cmp.mnemonic=='cmp' and cmp.op_str=='edi, 0x10000'
        queue=[start];kills=[];seen=set()
        while queue:
            addr=queue.pop()
            if addr in seen:continue
            seen.add(addr);i=lookup[addr]
            reads,writes=i.regs_access()
            assert not any(i.reg_name(r) in ('eax','ax','ah','al') for r in reads),(i.mnemonic,i.op_str)
            if i.mnemonic=='popal' or any(i.reg_name(r)=='eax' for r in writes):
                assert i.mnemonic in ('popal','mov','lea')
                kills.append([hex(addr),i.mnemonic,i.op_str]);continue
            assert i.mnemonic!='call'
            for dest in edges[addr]:
                assert dest>addr and dest in lookup
                queue.append(dest)
        assert len(kills)>=2
        data.append(dict(start=hex(target),ordinary_interior_entries=interior,cmp=hex(start),examined=len(seen),kills=kills))
    return data
if __name__=='__main__':
    result={hex(q['site_RVA']):{k:audit(q,k) for k in ['old','new']} for q in pairs}
    print(result)
    with (D/'liveness.json').open('x') as f:json.dump(result,f,indent=2)
