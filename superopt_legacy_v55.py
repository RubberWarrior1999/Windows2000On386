"""Rooted DISPLAY/VGA.DRV and KERNEL16 SSA; no descriptor/alias assumptions."""
import inspect,json,sys,collections,random
import superopt_ssa_v55 as s
from test_lea_mov_v52 import execute as oracle
sys.path.insert(0,str(s.prior.NT4))
import lea_preconditions_v27 as old
O=s.O;z=s.z
ALLOWED={'lea','mov','movzx','movsx','add','sub','inc','dec','neg','imul','mul','shl','sal','shr','sar','shld','shrd','rol','ror','and','or','xor','not','cmp','test'}
def main():
    src=inspect.getsource(old.ne_graph).replace("if target:roots[target[0]].add(target[1]);q['internal_target']=target","if target:q['internal_target']=target")
    ns=dict(old.__dict__);exec(compile(src,'v55-entry-only-NE','exec'),ns)
    sources=json.loads((s.v.R/'reports/lea-mov-v52/legacy.json').read_text())['modules'];sources=[r for r in sources if r['resident_module_name'] in ['DISPLAY','KERNEL']]
    modules=[];windows=[];rng=random.Random(5516);checks=0
    for row in sources:
        graph=ns['ne_graph'](s.v.Path(row['source']).read_bytes());counts=collections.Counter();queue=[]
        for seg,g in graph['graphs'].items():
            run=[];groups=[];mode=g['segment']['mode']
            for at,i in sorted(g['instructions'].items()):
                pure=i.mnemonic in ALLOWED and (i.mnemonic=='lea' or all(o.type!=s.d.X86_OP_MEM for o in i.operands))
                if not pure or run and at!=run[-1].address+run[-1].size:
                    if run:groups.append(run)
                    run=[]
                if pure:run.append(i)
            if run:groups.append(run)
            for group in groups:
                for width in range(3,17):counts[str(width)]+=max(0,len(group)-width+1)
                for width in [3,5,8,16]:
                    if len(group)<width:continue
                    window=group[-width:];ops=[i.mnemonic for i in window];score=ops.count('mul')*120+ops.count('imul')*100+width
                    queue.append((score,seg,mode,window))
        picked=0;seen=set()
        for score,seg,mode,window in sorted(queue,key=lambda x:-x[0]):
            if picked>=4:break
            blob=b''.join(bytes(i.bytes) for i in window)
            if blob in seen:continue
            seen.add(blob)
            try:state=s.execute(blob,mode);ssa=s.ssa(blob,mode)
            except (ValueError,z.Z3Exception):continue
            if state['events']:continue
            for n in range(16):
                values=[rng.getrandbits(32) for r in s.R];actual=oracle(blob,mode,values,0x202)
                predicted=[s.prior.number(state['regs'][r],values) for r in s.R]
                assert actual[0]==predicted;checks+=1
            windows.append(dict(module=row['resident_module_name'],locations=row['container_locations'],source=row['source'],
                source_sha256=row['sha256'],segment=seg,offset=window[0].address,mode=mode,original=blob.hex(),SSA=ssa,
                rooted_known_entry_graph=True,runtime_descriptors_or_aliases_proved=False,
                status='SSA_VALIDATED_NO_RUNTIME_ENCODING_OR_CPU_SELECTION',production_approved=False))
            picked+=1
        modules.append(dict(module=row['resident_module_name'],locations=row['container_locations'],windows_by_length=dict(counts),SSA_windows=picked))
    s.v.dump(O/'legacy-SSA.json',dict(status='PASS_BOUNDED_TYPED_SSA_ONLY',modules=modules,windows=windows,
        independent16_bit_contexts=checks,no_32bit_PIT_cost_assigned_to16bit_CS=True,
        runtime_alias_segment_entry_relocation_and_timing_gates_pending=True,production_approved=0,ISO_changes=0))
    print('LEGACY SSA PASS',len(windows),checks,flush=True)
if __name__=='__main__':main()
