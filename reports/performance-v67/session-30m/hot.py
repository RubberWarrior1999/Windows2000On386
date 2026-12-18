"""Two hot NT5 helpers. Preserve all guard branches and DWORD source reads."""
from exchange import *
def compile_pair(rva):
    x=next(x for x in ld(M)['direct_privileged_backend']['selected'] if x['rva']==rva)
    start=x['thunk_rva'];b=bytes.fromhex(x['thunk_bytes']);a=list(md.disasm(b,start))
    assert sum(i.size for i in a)==len(b)
    pos=start;remap={};blocks=[];skips=0;rewrites=[]
    for j,i in enumerate(a):
        at=i.address;remap[at]=pos
        if skips:skips-=1;continue
        dst=bytes(i.bytes)
        if dst in [bytes.fromhex('bf00000000'),bytes.fromhex('bf04000000')]:
            src=b[at-start:at-start+10]
            assert src[5:7]==b'\x8b\x45' and src[8:]==b'\x01\xc7' and a[j+3].mnemonic=='cmp' and a[j+3].op_str=='edi, 0x10000'
            dst=b'\x8b\x7d'+src[7:8]+(b'\x83\xc7\x04' if src[1] else b'')
            rewrites.append(dict(rva=hex(at),before=src.hex(),after=dst.hex(),disp=int.from_bytes(src[7:8],'little',signed=True),imm=src[1]))
            skips=2
        blocks.append((pos,i,dst));pos+=len(dst)
    assert len(rewrites)==(1 if rva==0x4e8e9 else 3)
    result=b'';edges=[];starts={i.address for _,i,_ in blocks}
    for at,i,dst in blocks:
        if i.mnemonic.startswith('j') or i.mnemonic=='call':
            t=i.operands[0].imm
            assert t in starts or t in (rva,rva+x['window_size'])
            goal=remap.get(t,t)
            dst=dst[:-i.imm_size]+(goal-at-len(dst)).to_bytes(i.imm_size,'little',signed=True)
            edges.append([hex(i.address),hex(t),hex(at),hex(goal)])
        result+=dst
    rebuilt=list(md.disasm(result,start));assert sum(i.size for i in rebuilt)==len(result)
    assert [(hex(i.address),hex(i.operands[0].imm)) for i in rebuilt if i.mnemonic.startswith('j') or i.mnemonic=='call']==[(u,v) for _,_,u,v in edges]
    assert len(b)-len(result)==(7 if rva==0x4e8e9 else 18)
    return dict(site_RVA=rva,helper_RVA=start,return_RVA=rva+x['window_size'],original=x['window_bytes'],old=b.hex(),new=result.hex(),rewrites=rewrites,edges=edges,saved=len(b)-len(result))
pairs=[compile_pair(i) for i in (0x4e8e9,0x64250)]
if __name__=='__main__':
    m,e=getmem(21,3)
    for q in pairs:
        h=q['helper_RVA'];s=q['site_RVA'];n=q['return_RVA']-s
        assert m.read(0x80400000+h,len(bytes.fromhex(q['old'])))==bytes.fromhex(q['old'])
        entry=m.read(0x80400000+s,n);print(hex(s),entry.hex(),q['rewrites'],len(q['edges']))
        assert entry[:5]==b'\xe9'+struct.pack('<i',h-s-5)
        q['entry']=entry.hex()
    with (D/'hot-pairs.json').open('x') as f:json.dump(dict(pairs=pairs,ram=e,sha=sha(M.read_bytes())),f,indent=2)
