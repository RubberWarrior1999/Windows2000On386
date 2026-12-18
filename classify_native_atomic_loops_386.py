"""Conservative symbolic triage of arithmetic/bitwise CAS-loop candidates.

Recognize desired = f(expected), independently of incidental ALU instructions.
This is discovery, not a proof authorizing removal of conditions, observable
old values, stack stores, calls, memory faults or retry-side effects.
"""
import json,collections
from pathlib import Path
import direct_386_backend as d
import rewrite_blocks_386 as b
R=d.R;MASK=0xffffffff
def const(v):return ('const',v&MASK)
def expr(op,x,y=None):
    if y is None:return (op,x)
    if op in ('add','and','or','xor') and x[0]=='const' and y[0]!='const':x,y=y,x
    if y[0]=='const':
        if y[1]==0 and op in ('add','sub','or','xor'):return x
        if op=='sub':return expr('add',x,const(-y[1]))
        if op=='and' and y[1]==MASK:return x
    if x==y and op in ('sub','xor'):return const(0)
    return (op,x,y)
def contains(x,needle):return x==needle or any(contains(v,needle) for v in x[1:] if isinstance(v,tuple))

def classify(loop):
    regs={r:('reg',r) for r in b.FAMILIES if r in d.SAVED};memory={};stores=[];conditions=[];barriers=[];p=d.pefile.PE(loop['source'],fast_load=True)
    def address(o):
        result=const(o['disp'])
        if o['base']:result=expr('add',result,regs[o['base']])
        if o['index']:result=expr('add',result,expr('mul',regs[o['index']],const(o['scale'])))
        return result
    def value(o):
        if o['kind']=='imm':return const(o['value'])
        if o['kind']=='reg':
            v=regs[o['family']];return v if o['width']==4 else ('part',v,o['shift'],o['width']*8)
        addr=address(o);return memory.get(addr,('read',addr))
    def write(o,v):
        if o['kind']=='mem':
            addr=address(o);memory[addr]=v;stores.append((addr,v));return
        if o['width']==4:regs[o['family']]=v;return
        old=regs[o['family']];part=('part',old,o['shift'],o['width']*8)
        if v[0] in ('and','or','xor') and v[1]==part and v[2][0]=='const':
            mask=(1<<(o['width']*8))-1;c=v[2][1]&mask
            full=((~(mask<<o['shift']))&MASK)|(c<<o['shift']) if v[0]=='and' else c<<o['shift']
            regs[o['family']]=expr(v[0],old,const(full))
        else:regs[o['family']]=('partial_write',old,v,o['shift'],o['width'])
    for row in loop['instructions']:
        i=next(d.MD.disasm(bytes.fromhex(row['bytes']),row['rva']));op=i.mnemonic.removeprefix('lock ')
        try:args=[b.operand(i,o) for o in i.operands]
        except ValueError:barriers.append('Non-GPR/special-segment operation');continue
        if i.address==loop['cmp_rva']:
            expected=regs['eax'];desired=value(args[1]);addr=address(args[0]);break
        if op.startswith('j'):conditions.append(dict(rva=i.address,asm=row['asm'],target=args[0].get('value') if args else None));continue
        if op=='call':
            barriers.append('Call inside candidate span');regs.update({r:('call_clobber',r,i.address) for r in ('eax','ecx','edx')});continue
        if op in ('cmp','test','nop'):continue
        if op=='mov':write(args[0],value(args[1]));continue
        if op=='lea':write(args[0],address(args[1]));continue
        if op in ('add','sub','and','or','xor'):
            write(args[0],expr(op,value(args[0]),value(args[1])));continue
        if op in ('inc','dec'):write(args[0],expr('add',value(args[0]),const(1 if op=='inc' else -1)));continue
        if op in ('not','neg'):write(args[0],expr(op,value(args[0])));continue
        if op in ('bts','btr','btc'):
            bit=value(args[1]);write(args[0],(op,value(args[0]),bit));continue
        barriers.append('Unsupported symbolic operation: '+op)
        writes=i.regs_access()[1]
        for r in writes:
            name=i.reg_name(r)
            if name in b.FAMILIES:regs[b.FAMILIES[name][0]]=('unknown',name,i.address)
    else:return dict(classification='unresolved',reason='Target CAS not decoded')
    operations=[];argument=None
    if desired==expected:operations=['LOCK OR 0 (identity only)']
    elif desired[0] in ('not','neg') and desired[1]==expected:operations=['LOCK '+desired[0].upper()]
    elif desired[0] in ('add','and','or','xor') and desired[1]==expected and not contains(desired[2],expected):
        argument=desired[2];operations=['LOCK '+desired[0].upper()]
        if argument[0]=='const':
            v=argument[1]
            if desired[0]=='add' and v==1:operations=['LOCK INC']
            if desired[0]=='add' and v==MASK:operations=['LOCK DEC','LOCK SUB 1']
            if desired[0]=='or' and v and v&(v-1)==0:operations.append('LOCK BTS '+str(v.bit_length()-1))
            if desired[0]=='xor' and v and v&(v-1)==0:operations.append('LOCK BTC '+str(v.bit_length()-1))
            clear=(~v)&MASK
            if desired[0]=='and' and clear and clear&(clear-1)==0:operations.append('LOCK BTR '+str(clear.bit_length()-1))
    elif desired[0] in ('bts','btr','btc') and desired[1]==expected:operations=['LOCK '+desired[0].upper()];argument=desired[2]
    elif not contains(desired,expected):operations=['XCHG candidate (requires unconditional exchange/retry proof)']
    blockers=list(dict.fromkeys(barriers))
    if conditions:blockers.append('Conditional branches inside candidate span; predicates and retry edges must be preserved atomically')
    dependent={r:repr(v) for r,v in regs.items() if contains(v,expected)}
    if dependent:blockers.append('Old/new-value dependent register results require liveness proof')
    if stores:blockers.append('Stack/global stores inside the loop require side-effect and memory-liveness proof')
    blockers.append('CAS-success flags differ from arithmetic/bit-operation flags; BTS/BTR/BTC return the old bit in CF')
    return dict(classification='algebraic_candidate' if operations else 'not_a_simple_native_operation',native_candidates=operations,argument=repr(argument),
        expected=repr(expected),desired=repr(desired),address=repr(addr),dependent_registers=dependent,conditions=conditions,blockers=blockers,
        applied=False,reason='Algebra alone does not prove observable whole-loop equivalence')

def main():
    report=R/'reports/native-atomic-opportunities';data=json.loads((report/'audit.json').read_text());assert data['status']=='PASS';rows=[]
    for loop in data['loops']:rows.append(dict(loop,review=classify(loop)))
    summary=collections.Counter(op for row in rows for op in row['review'].get('native_candidates',[]))
    result=dict(status='PASS',loop_candidates=len(rows),user_loops=sum(x['mode']=='user' for x in rows),potential_families=dict(summary),loops=rows,
        approved_whole_loop_replacements=0,native_families_reviewed=['LOCK INC','LOCK DEC','LOCK ADD','LOCK SUB','LOCK AND','LOCK OR','LOCK XOR','LOCK NOT','LOCK NEG','LOCK BTS','LOCK BTR','LOCK BTC','XCHG'],
        constraints='Conditional counters/bit sets, returned old values, per-retry side effects and exit flags prevent blind substitution; no Ring-3 CLI/STI')
    (report/'loop-review.json').write_text(json.dumps(result,indent=2)+'\n');print('LOOPS',len(rows),'families',dict(summary),flush=True)
if __name__=='__main__':main()
