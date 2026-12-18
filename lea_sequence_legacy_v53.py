"""VGA.DRV DISPLAY and legacy KERNEL: actual16-bit code and symbolic blocks."""
import inspect,json,sys,collections,random
import lea_sequences_v53 as s
from test_lea_mov_v52 import execute as native
sys.path.insert(0,str(s.NT4))
import lea_preconditions_v27 as p
v=s.v;O=s.O
ALLOWED={'lea','mov','movzx','movsx','add','sub','inc','dec','shl','sal','shr','sar','imul','neg','and','or','xor','cmp','test','not'}
def main():
    source=inspect.getsource(p.ne_graph).replace("if target:roots[target[0]].add(target[1]);q['internal_target']=target","if target:q['internal_target']=target")
    ns=dict(p.__dict__);exec(compile(source,'v53-NE-root-authority','exec'),ns)
    legacy=json.loads((v.R/'reports/lea-mov-v52/legacy.json').read_text());rows=[r for r in legacy['modules'] if r['resident_module_name'] in ['DISPLAY','KERNEL']]
    result=[];sites=[];checks=0;rng=random.Random(5316)
    for row in rows:
        graph=ns['ne_graph'](v.Path(row['source']).read_bytes());count=0;examined=0;selected=collections.Counter()
        for seg,g in graph['graphs'].items():
            ins=g['instructions'];mode=g['segment']['mode']
            for start in sorted(ins):
                at=start;run=[]
                for k in range(5):
                    if at not in ins:break
                    i=ins[at]
                    if i.mnemonic not in ALLOWED or i.mnemonic!='lea' and any(o.type==v.d.X86_OP_MEM for o in i.operands):break
                    run.append(i);at+=i.size
                    if len(run)<2 or not any(x.mnemonic=='lea' for x in run):continue
                    count+=1;family='+'.join(x.mnemonic for x in run)
                    if examined>=32 or selected[family]:continue
                    old=b''.join(bytes(x.bytes) for x in run)
                    try:s.execute(old,mode)
                    except (ValueError,s.z.Z3Exception):continue
                    selected[family]+=1;examined+=1;alts=s.synthesize(old,limit=8,mode=mode)
                    if not alts:continue
                    for a in alts:
                        for trial in range(8):
                            inputs=[rng.getrandbits(32) for _ in s.R];flags=2|(rng.getrandbits(12)&0xcd5)
                            x=native(old,mode,inputs,flags);y=native(bytes.fromhex(a['new']),mode,inputs,flags)
                            assert x[0]==y[0]
                            state=s.execute(old,mode)
                            for f,b in dict(CF=0,PF=2,AF=4,ZF=6,SF=7,OF=11).items():
                                if f not in state['undefined']:assert bool(x[1]&(1<<b))==bool(y[1]&(1<<b))
                            if a['strict_proved']:assert x==y
                            checks+=1
                    sites.append(dict(resident_module=row['resident_module_name'],locations=row['container_locations'],source=row['source'],
                        source_sha256=row['sha256'],segment=seg,offset=start,mode=mode,old=old.hex(),
                        asm=[x.mnemonic+' '+x.op_str for x in run],alternatives=alts,rooted_code=True,
                        runtime_descriptor_proved=False,unresolved_indirect_jumps=len(g['unresolved_jumps']),
                        concrete16_PIT_and_exception_gates_passed=False,production_approved=False))
        result.append(dict(resident_module=row['resident_module_name'],locations=row['container_locations'],
            rooted_windows=count,diverse_windows_synthesized=examined))
        print('LEGACY SEQUENCES',row['resident_module_name'],count,examined,flush=True)
    v.dump(O/'legacy-sites.json',dict(status='COMPLETE_BOUNDED_LEGACY_GRAPH_AND_SYNTHESIS',modules=result,sites=sites,
        independent16_bit_differentials=checks,VGA_DRV_identity='NE resident DISPLAY, physical container /I386/VGA.DR_; not absent merely because extracted filename is payload.bin.',
        production_approved=0,actual_bytes_recovered=0,ISO_changes=0,
        limitations='Entry-table/CS:IP/direct graphs only, up to32 diverse blocks per module. Descriptor aliases and all indirect/far entries remain unproved. Runtime CPU clocks for32-bit prototypes are not assigned to these16-bit code segments.'))
if __name__=='__main__':main()
