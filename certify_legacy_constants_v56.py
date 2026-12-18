"""Reject raw NE zero constants whose immediate is an imported loader fixup."""
import json,struct
from pathlib import Path
import scan_legacy_constants_v56 as scan
f=scan.f

def absolute_export(raw,ordinal):
    n=struct.unpack_from('<I',raw,60)[0]
    u=lambda off:struct.unpack_from('<H',raw,n+off)[0]
    p=n+u(4);end=p+u(6);first=1
    while p+2<=end:
        count,typ=raw[p:p+2];p+=2
        if not count:break
        size=0 if typ==0 else 6 if typ==255 else 3
        if first<=ordinal<first+count:
            at=p+(ordinal-first)*size
            assert typ==254 and at+size<=end
            return dict(bundle_type=typ,entry_bytes=raw[at:at+size].hex(),value=struct.unpack_from('<H',raw,at+1)[0])
        p+=count*size;first+=count
    raise ValueError('No absolute export')

def main():
    discovery=json.loads((f.O/'legacy-constants.json').read_text())
    assert all(g['updates']<=400000 and g['fixed_point_complete'] for m in discovery['modules'] for g in m.get('graphs',[]))
    sources=json.loads((f.R/'reports/lea-mov-v52/legacy.json').read_text())['modules']
    provider=next(m for m in sources if m['resident_module_name']=='KERNEL')
    raw=Path(provider['source']).read_bytes();assert f.d.sha(raw)==provider['sha256']
    export=absolute_export(raw,114);assert export['value']==8
    rows=[]
    for candidate in discovery['constant_multiplications']:
        data=Path(candidate['source']).read_bytes();assert f.d.sha(data)==candidate['source_sha256']
        n=struct.unpack_from('<I',data,60)[0];u=lambda off:struct.unpack_from('<H',data,n+off)[0]
        ref=struct.unpack_from('<H',data,n+u(0x28))[0];p=n+u(0x2a)+ref
        module=data[p+1:p+1+data[p]].decode('ascii');assert module=='KERNEL'
        graph=scan.legacy.ne_graph(data)
        fixups=[r for r in graph['relocations'] if r['segment']==candidate['segment'] and r['source_offset']==candidate['offset']-1]
        assert len(fixups)==1
        fixup=fixups[0];assert (fixup['source_type'],fixup['flags'],fixup['target1'],fixup['target2'])==(0,5,1,114)
        assert data[candidate['file_offset']-2:candidate['file_offset']]==bytes.fromhex('b400')
        rows.append(dict(**candidate,loader_fixup=fixup,import_module=module,import_ordinal=114,
            raw_immediate=0,provider_absolute_value=8,loaded_immediate=8,
            certified_disposition='REJECT_RAW_ZERO_CONSTANT_LOADER_PATCHES_AH',
            loaded_product='AX = unsigned(AL) * 8; upper16 EAX preserved',
            all_runtime_provider_bindings_certified=False,production_promoted=False))
    z=f.z;al=z.BitVec('AL',8);upper=z.BitVec('upper_EAX',16);word=z.BitVec('same_SS_word',16)
    product=z.ZeroExt(8,al)*z.BitVecVal(8,16)
    shifted=z.ZeroExt(8,al)<<3
    original=z.Concat(upper,product+word);alternative=z.Concat(upper,shifted+word)
    eq=z.Solver();eq.add(original!=alternative);assert eq.check()==z.unsat
    query=f.O/'proofs/NE-provider8-MULAH-to-SHL3.smt2';query.write_text(eq.to_smt2(),encoding='utf-8')
    bad=z.Solver();bad.add(product!=z.BitVecVal(0,16));assert bad.check()==z.sat
    report=dict(status='PASS_RAW_CONSTANTS_REJECTED',NE_modules=len(discovery['modules']),
        raw_constant_discoveries=len(rows),loader_independent_zero_constants=0,candidates=rows,
        provider=dict(source=provider['source'],sha256=provider['sha256'],ordinal=114,**export),
        conditional_arithmetic_identity=dict(precondition='Actual provider ordinal114 is absolute8; same16-bit SS read for following ADD',
            original='MOV AH,8; MUL AH; ADD AX,[BP+12h]',alternative='MOV AH,0; SHL AX,3; ADD AX,[BP+12h]',
            result='unsat',query=str(query),sha256=f.d.sha(query.read_bytes()),
            all_final_GPR_bits_equal=True,final_ADD_inputs_equal=True,final_ADD_overwrites_all_six_arithmetic_flags=True,
            memory_read_segment_address_width_unchanged=True,raw_zero_counterexample_AL=bad.model().eval(al).as_long(),
            qualification='Arithmetic identity only, not an emitted/placed NE candidate. Loader binding, entries, fault restart and actual16-bit-CS CPU costs remain unproved.'),
        new_NE_candidates_benchmarked=0,production_approved=0,ISO_changes=0)
    f.s.v.dump(f.O/'legacy-fixup-certification.json',report)
    print('NE FIXUP CERTIFICATION PASS',len(rows),'raw constants rejected; conditional product identity UNSAT')

if __name__=='__main__':main()
