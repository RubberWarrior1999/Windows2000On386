"""Pair the complete twice28 window including the unchanged stack spill."""
import inspect,json,struct,sys
import constant_costs_v56 as c
f=c.f

def configure():
    window=next(w for w in json.loads((c.O/'target-proofs.json').read_text())['windows'] if w['name']=='ntoskrnl-twice28-with-definitions')
    prefix=f.d.asm('lea esi,[edi+edi-1];mov eax,edi',0);spill=f.d.asm('mov dword ptr [ebp-0x14],esi',0)
    enter=f.d.asm('push ebp;mov ebp,0x88000',0);leave=f.d.asm('pop ebp',0)
    def placed(raw):
        raw=bytes.fromhex(raw);assert raw.startswith(prefix)
        return (enter+prefix+spill+raw[len(prefix):]+leave).hex()
    def pairs():
        rows=[]
        for alt in window['alternatives']:
            old=placed(window['old']);new=placed(alt['new'])
            rows.append(dict(id=len(rows),family='ntoskrnl-twice28-with-common-spill',old=old,new=new,
                original_bytes=len(bytes.fromhex(old)),new_bytes=len(bytes.fromhex(new)),proof=alt['proof'],
                source_window_bytes=window['original_bytes']+len(spill),alternative_source_window_bytes=alt['bytes']+len(spill),
                common_fixture_wrapper_bytes=len(enter)+len(leave),construction='PROVED_REGISTER_SLICE_WITH_IDENTICAL_PREFIX_AND_SPILL'))
        control=f.d.asm('mov eax,edx;add eax,1;sub eax,1;xor eax,edx;xor eax,edx;cmp ecx,esi',0).hex()
        rows.append(dict(id=len(rows),family='CLOCK_CONTROL',old=control,new=control,original_bytes=len(bytes.fromhex(control)),new_bytes=len(bytes.fromhex(control))))
        return rows
    c.OUT=c.O/'twice28-with-spill-costs';c.pairs=pairs
    for name in ['run','summarize']:
        text=inspect.getsource(getattr(c,name)).replace('win2000-constant-v56-costs-','win2000-v56-twice28-spill-r2-')
        exec(compile(text,'v56-twice28-spill-'+name,'exec'),c.__dict__)
    return c

def summarize():
    module=configure();module.summarize();path=c.OUT/'results.json';result=json.loads(path.read_text())
    for row in result['results']:
        raw=json.loads(__import__('pathlib').Path(row['raw_result']).read_text())
        # The private launcher saves the final RAM image alongside its result.
        folder=__import__('pathlib').Path(row['raw_result']).parent
        dumps=list(folder.glob('*.bin'))
        memory=[p for p in dumps if p.stat().st_size>0x88000]
        assert len(memory)==1,(folder,dumps)
        with memory[0].open('rb') as stream:stream.seek(0x87fec);value=struct.unpack('<I',stream.read(4))[0]
        assert value==0x2040607f,(row['cpu'],hex(value))
        row['actual_final_spill']=hex(value)
    result['scope']='Complete source window including its original32-bit spill, plus identical PUSH EBP/MOV EBP,fixed-frame/POP EBP fixture. Paired comparisons include all data/stack accesses; Windows placement and fault restart remain separate gates.'
    result['memory_equivalence_argument']='Original definitions precede the same spill in both programs, writing the same32-bit ESI to the same EBP-14 address, before either arithmetic slice diverges. Original slice SMT proof gives identical final GPRs/flags. Fixture stack and spill locations are disjoint.'
    result['source_window_bytes']=17;result['common_fixture_wrapper_bytes']=7
    f.s.v.dump(path,result)

if __name__=='__main__':
    action=sys.argv[1]
    if action=='summarize':summarize()
    elif action=='build':configure().build()
    else:configure().run(action)
