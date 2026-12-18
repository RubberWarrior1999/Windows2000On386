"""Source-bound DXT research; never edits images or awards integration certificates."""
import collections, inspect, itertools, json, struct, sys
from pathlib import Path
from contracts_v61 import OUT, put, prove
from active_helpers_v58 import R, read, sha, dependency
import build_user_atomics_v35 as builder
import direct_386_backend as d
sys.path.insert(0,str(R.parent/'superopt-shared-ssa-v58'))
from encoding_grammar import xchg_encodings
sys.path.insert(0,str(R.parent/'superopt-shared-ssa-v61'))
from permutation_grammar import atoms as register_atoms

def candidate():
    inv=read(R/'reports/helper-closure-v59/inventory.json')
    h=next(x for x in inv['helpers'] if x['image_sha256']=='ec026e082191b75b3ff2f00d3e9da0e43aea1dfd236fd846ecf1410f44beca36' and x['start']==0x58a00)
    im=next(i for i in inv['images'] if i['image_sha256']==h['image_sha256'])
    raw=Path(im['path']).read_bytes();assert sha(raw)==h['image_sha256']
    g=next(x for x in read(R/'reports/helper-closure-v59/external-code-read-contracts.json')['records'] if x['source_helper']==h['id'])
    iat=g['guard']['iat_rva'];old,identity=builder.helper('InterlockedIncrement',iat,h['start'])
    assert old==d.pefile.PE(data=raw,fast_load=True).get_data(h['start'],h['bytes'])
    source=inspect.getsource(builder.helper);needle="'push ecx','mov ecx,eax','mov eax,[esp+4]','mov [esp+4],ecx','pop ecx'"
    assert source.count(needle)==1
    ns=dict(builder.__dict__);exec(compile(source.replace(needle,"'xchg eax,[esp]'"),'v61-preserved-XCHG-seed','exec'),ns)
    new,_=ns['helper']('InterlockedIncrement',iat,h['start'])
    assert (len(old),len(new))==(151,142)
    return inv,h,im,iat,identity,old,new

def permutations():
    """Finite symbolic permutation search, retaining encoding and memory contracts."""
    regs=['eax','ecx','edx'];slots=regs+['[esp]'];atoms=[(r['operation'],r['destination'],r['source'],bytes.fromhex(r['hex'])) for r in register_atoms(regs)]
    for a,b in itertools.combinations(slots,2):
        if '[' in a+b:atoms.append(('xchg',a,b,d.asm('xchg '+a+','+b,0)))
    for a,b in itertools.permutations(slots,2):
        if '[' in a+b:atoms.append(('mov',a,b,d.asm('mov '+a+','+b,0)))
    initial=tuple(range(4));front=[(initial,b'',[])];seen=set();found=[];expanded=0
    targets=[('stack_swap_all_registers_live',(3,1,2,0),()),('register_swap_all_live',(1,0,2,3),()),('register_swap_EDX_dead',(1,0,None,3),('edx',)),('register_swap_keep_temporary',(1,0,0,3),())]
    for depth in range(1,5):
        nxt=[]
        for state,raw,ops in front:
            for op,a,b,blob in atoms:
                expanded+=1;v=list(state);ai=slots.index(a);bi=slots.index(b)
                if op=='xchg':v[ai],v[bi]=v[bi],v[ai]
                else:v[ai]=v[bi]
                v=tuple(v);code=raw+blob;hist=ops+[op+' '+a+','+b]
                if v==state or len(code)>8:continue
                # Preserve different instruction mixes and stack-lock obligations.
                mix=tuple(sorted(collections.Counter(x.split()[0]+(':stack' if '[esp]' in x else '') for x in hist).items()))
                key=(v,len(code),mix)
                if key in seen:continue
                seen.add(key)
                for name,target,dead in targets:
                    if all(w is None or w==v[i] for i,w in enumerate(target)):
                        found.append(dict(contract=name,dead_temporaries=list(dead),bytes=len(code),hex=code.hex(),instructions=hist,implicit_locked_stack_RMW=any(x.startswith('xchg') and '[esp]' in x for x in hist),estimated_cycles=None,measured_cycles=None))
                nxt.append((v,code,hist))
        front=nxt
    # Previously demonstrated encodings remain permanent even if representative
    # selection changes when the grammar expands. They do not consume new budget.
    previous=OUT/'DXTMSFT/permutations.json';permanent=read(previous)['alternatives'] if previous.exists() else []
    keys={(r['hex'],r['contract']) for r in found}
    for item in permanent:
        if (item['hex'],item['contract']) not in keys:found.append(item);keys.add((item['hex'],item['contract']))
    for item in found:item['permanent']=True;item['outside_new_candidate_budget']=True
    z=dependency('z3');proofs=[]
    for item in found:
        vals={k:z.BitVec('perm_'+k.replace('[esp]','stack'),32) for k in slots};initial=dict(vals)
        for text in item['instructions']:
            op,args=text.split(' ',1);a,b=args.split(',')
            if op=='xchg':vals[a],vals[b]=vals[b],vals[a]
            else:vals[a]=vals[b]
        a,b=('eax','[esp]') if item['contract'].startswith('stack') else ('eax','ecx');expected=dict(initial);expected[a],expected[b]=expected[b],expected[a]
        if item['contract']=='register_swap_keep_temporary':expected['edx']=initial['eax']
        bad=z.Or(*[vals[k]!=expected[k] for k in slots if k not in item['dead_temporaries']])
        item['proof']=prove('permutation-'+item['hex']+'-'+item['contract'],bad,z,dict(full_live_GPR=True,flags='MOV and XCHG preserve EFLAGS',memory='Successful access only; memory XCHG has implicit LOCK; no fault/stack certificate',dead_temporaries=item['dead_temporaries']),'unsat')
    return dict(expanded=expanded,max_depth=4,max_bytes=8,alternatives=found,previous_alternatives_preserved=len(permanent),new_candidate_budget_charge_for_previous=0,register_grammar=str(R.parent/'superopt-shared-ssa-v61/permutation_grammar.py'),register_grammar_sha256=sha((R.parent/'superopt-shared-ssa-v61/permutation_grammar.py').read_bytes()),reference_grammar=str(R.parent/'superopt-shared-ssa-v58/encoding_grammar.py'),reference_grammar_sha256=sha((R.parent/'superopt-shared-ssa-v58/encoding_grammar.py').read_bytes()),optimality='Bounded representative enumeration by state/length/instruction mix, not measured-cost dominance or global optimality; permanent encodings retained')

def main():
    inv,h,im,iat,identity,old,new=candidate();directory=OUT/'DXTMSFT';directory.mkdir(exist_ok=True)
    for name,raw in [('original-151.bin',old),('permanent-XCHG-142.bin',new)]:
        p=directory/name
        if p.exists():assert p.read_bytes()==raw,'Permanent seed changed'
        else:p.write_bytes(raw)
    z=dependency('z3');sp=z.BitVec('esp',32);memory=z.Array('stack_bytes',z.BitVecSort(32),z.BitVecSort(8));registers={r:z.BitVec(r,32) for r in ['eax','ecx','edx','ebx','ebp','esi','edi']};registers['esp']=sp
    def load(m,a):return z.Concat(*[z.Select(m,a+i) for i in range(3,-1,-1)])
    def store(m,a,v):
        for i in range(4):m=z.Store(m,a+i,z.Extract(8*i+7,8*i,v))
        return m
    # Execute each original instruction explicitly; memory is byte-addressed.
    a=dict(registers);a['esp']-=4;ma=store(memory,a['esp'],a['ecx']);a['ecx']=a['eax'];a['eax']=load(ma,a['esp']+4);ma=store(ma,a['esp']+4,a['ecx']);a['ecx']=load(ma,a['esp']);a['esp']+=4
    bstate=dict(registers);bstate['eax']=load(memory,sp);mb=store(memory,sp,registers['eax'])
    proofs=[prove('DXT-live-relay-state',z.Or(*[a[r]!=bstate[r] for r in registers],*[z.Select(ma,sp+i)!=z.Select(mb,sp+i) for i in range(16)]),z,dict(scope='All eight GPRs and live return/flags/argument stack words; these MOV/PUSH/POP/XCHG instructions preserve flags. Discarded scratch is dead, successful stack accesses only'),'unsat'),prove('DXT-discarded-stack-write-observer',z.Or(*[z.Select(ma,sp-4+i)!=z.Select(mb,sp-4+i) for i in range(4)]),z,dict(scope='Counterexample if discarded scratch below ESP is observable'),'sat')]
    # The common tail immediately overwrites the transient PUSH ECX residue.
    # PUSH [ESP+4]; POPFD; RET 4 writes saved flags at S-4 in BOTH variants.
    flag_a=load(ma,sp+4);flag_b=load(mb,sp+4);tail_a=store(ma,sp-4,flag_a);tail_b=store(mb,sp-4,flag_b)
    proofs.append(prove('DXT-complete-fallback-memory-and-state',z.Or(tail_a!=tail_b,flag_a!=flag_b,load(tail_a,sp)!=load(tail_b,sp),*[a[r]!=bstate[r] for r in registers]),z,dict(scope='Complete normal fallback tail: byte-addressed entire memory arrays, eight GPRs, identical POPFD input, same RET target and ESP adjustment. Common PUSH overwrites the transient residue. Fault/async observations before this kill remain separate'),'unsat'))
    # All guard bytes/addresses remain identical. Short JNEs target the same relay.
    exchange=next(i for i in d.MD.disasm(new,h['start']) if i.mnemonic=='xchg')
    prefix=exchange.address-h['start'];assert old[:prefix]==new[:prefix]
    consumers=[s for s in inv['sites'] if s['helper']==h['id']];assert len(consumers)==55
    measured=[]
    for unroll in [1,2]:
        source=OUT/f'PIT-u{unroll}/results.json';doc=read(source)
        for r in doc['rows']:
            if r['name'].startswith('DXTMSFT-'):
                measured.append(dict(CPU=r['CPU'],path=r['name'].split('-')[-1],unroll=unroll,cycles_saved=r['paired_cycles_saved'],interval=r['saving_interval'],endpoints_equal=r['full_endpoints_equal'],source=str(source),source_sha256=sha(source.read_bytes()),scope='86Box Ring0 full-body PIT; not Windows or user-mode timing'))
    blockers=['No closed proof that every code reader/copy/template/reference accepts the shortened body','Transient stack scratch before its common overwrite needs alias, escape, reentry and asynchronous observer closure; normal exit memory is equal','Memory XCHG implicit LOCK and fault/restart/stack-growth contract require local validation','Finite Windows A/B does not close changed-stack faults, general unwind or concurrent changes','Representative coverage of all 55 consumers and fallback remains incomplete; finite workload counts live in separate source-bound profiles','Layout/relocations and selector/self-restoration lifecycle not certified']
    seed=dict(project='Windows2000',source_image=im,helper=h['id'],RVA=h['start'],original_hex=old.hex(),candidate_hex=new.hex(),original_sha256=sha(old),candidate_sha256=sha(new),original_bytes=len(old),candidate_bytes=len(new),potential_bytes=9,certified_free_bytes=0,recovered_interval=[h['start']+len(new),h['start']+len(old)],permanent=True,outside_new_candidate_budget=True,recognized_guard_prefix_unchanged_bytes=prefix,recognized_path_unchanged=True,identity=identity,proofs=proofs,measurements=measured,blocking_obligations=blockers,integration_certificate=None,trampolines_removed=0)
    put('DXTMSFT/permanent-seed.json',seed)
    put('DXTMSFT/consumers.json',dict(image_sha256=h['image_sha256'],consumers=[dict(site=s['id'],RVA=s['rva'],effective_bytes=s['effective'],count=None,recognized_count=None,fallback_count=None,frequency_status='NO_GLOBAL_RATE; SEE_SEPARATE_SOURCE_BOUND_WORKLOAD_PROFILES') for s in consumers],counts_are_not_zero=True,workload_profiles=[str(p) for p in (directory/'windows-frequency').glob('measured-consumers-*.json')]))
    put('DXTMSFT/permutations.json',permutations())
    put('DXTMSFT/recognized-path-review.json',dict(candidates=[dict(name='Combine adjacent signature CMPs',status='NOT_ACCEPTED',reason='Changes read width/order and may fault on bytes not read after an earlier mismatch'),dict(name='MOV EAX,1 to XOR/INC',status='NOT_ACCEPTED',reason='Changes flags observable on target memory fault'),dict(name='MOV EAX,1 to PUSH 1/POP EAX',status='CONDITIONAL_ONLY',reason='New stack write/access; no committed-private-stack exception certificate'),dict(name='CALL/POP/SUB image base to immediate',status='CONDITIONAL_ONLY',reason='Needs rebasing fixups and preservation of flags at signature-read faults'),dict(name='Remove or cache recognition',status='REJECTED',reason='Would require separate immutable-IAT/provider/lifetime contract; fallback remains mandatory')],approved_hot_path_transformations=0))
    print('DXT preserved 142 bytes, 55 consumers,',len(measured),'existing complete-path PIT rows; certified bytes 0',flush=True)

if __name__=='__main__':main()
