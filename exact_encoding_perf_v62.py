"""Bounded length DP using real LEA/ALU encodings, never executable padding."""
import itertools,json
from perf_storage_v59 import R,sha
import synth_x86_perf_v61 as e
e.OUT=R/'reports/performance-v62'
def forms(i):
    out={bytes(i.bytes)};a=i.operands
    if i.mnemonic=='lea' and len(a)==2 and a[0].type==1 and a[0].size==4 and i.addr_size==4:
        name=i.reg_name(a[0].reg);base=i.reg_name(a[1].mem.base) if a[1].mem.base else None;index=i.reg_name(a[1].mem.index) if a[1].mem.index else None
        if name in e.s.R and (base is None or base in e.s.R) and (index is None or index in e.s.R):
            dst=e.s.R.index(name);b=e.s.R.index(base) if base else None;n=e.s.R.index(index) if index else None;scale=a[1].mem.scale;disp=a[1].mem.disp&0xffffffff
            out.update(e.s.prior.enc_lea(dst,b,n,scale,disp))
            if scale==1 and b is not None and n is not None and b!=4:out.update(e.s.prior.enc_lea(dst,n,b,scale,disp))
    group={'add':0,'or':1,'adc':2,'sbb':3,'and':4,'sub':5,'xor':6,'cmp':7}
    if i.mnemonic in group and len(a)==2 and a[0].type==1 and a[1].type==2 and a[0].size==4:
        name=i.reg_name(a[0].reg)
        if name in e.s.R:
            dst=e.s.R.index(name);op=group[i.mnemonic];value=a[1].imm&0xffffffff;signed=value if value<0x80000000 else value-0x100000000
            out.add(bytes([0x81,0xc0+(op<<3)+dst])+value.to_bytes(4,'little'))
            if -128<=signed<=127:out.add(bytes([0x83,0xc0+(op<<3)+dst,value&255]))
            if dst==0:out.add(bytes([0x05+(op<<3)])+value.to_bytes(4,'little'))
    return sorted(out,key=lambda b:(len(b),b))
def exact(raw,length,beam=16):
    table={0:[b'']};truncated=False
    for i in e.s.m.instructions(raw):
        nxt={}
        for size,programs in table.items():
            for program,body in itertools.product(programs,forms(i)):
                n=size+len(body)
                if n>length:continue
                bucket=nxt.setdefault(n,[])
                if program+body in bucket:continue
                if len(bucket)<beam:bucket.append(program+body)
                else:truncated=True
        table=nxt
    return table.get(length,[]),truncated
def main():
    out=e.OUT;sites=[]
    for path in (out/'active-synthesis').glob('*.json'):
        d=json.loads(path.read_text())
        for site in d['sites']:
            if site['unconditional']:sites.append(dict(module=site['module'],SHA256=site['image_SHA256'],RVA=site['RVA'],original=site['original'],seed=site['unconditional'][0]['new']))
    k=json.loads((out/'pilots/audit.json').read_text())['pilots'][1];sites.append(dict(module=k['module'],SHA256=k['SHA256'],RVA=k['RVA'],original=k['original'],seed=k['alternative']))
    rows=[]
    for site in sites:
        codes,truncated=exact(bytes.fromhex(site['seed']),len(bytes.fromhex(site['original'])));alternatives=[]
        for code in codes:
            proof=e.prove(bytes.fromhex(site['original']),code)
            if proof['proved']:alternatives.append(dict(new=code.hex(),assembly=[i.mnemonic+' '+i.op_str for i in e.s.m.instructions(code)],proof=proof))
        rows.append(dict(site,exact_length_alternatives=alternatives,length_DP_truncated=truncated,all_entries_closed=False,next_instruction_address_unchanged=True,bytes_recovered=0,padding_instructions_added=0,integration=False))
    (out/'exact-encoding.json').write_text(json.dumps(dict(sites=rows,grammar='USE32 register LEA ModRM/SIB/disp8/disp32 and ALU immediate 81/83/accumulator encodings',scope='Register-only mathematical equivalence; same outer window size; no entry/fetch/exception certificate'),indent=2));print([(r['module'],hex(r['RVA']),len(r['exact_length_alternatives'])) for r in rows])
if __name__=='__main__':main()
