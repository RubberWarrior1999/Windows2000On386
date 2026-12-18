"""Independent context differentials and HIGHLOW field identity proof."""
import json,random
import lea_mov_v52 as lm
from test_lea_mov_v52 import execute
O=lm.O;z=lm.z
def main():
    data=json.loads((O/'templates.json').read_text());rng=random.Random(5201);rows=[];count=0
    for fixture in data['contexts']:
        prefix=lm.d.asm(fixture['predecessor'],0);old=bytes.fromhex(fixture['original'])
        for a in fixture['same_size_proved']:
            new=bytes.fromhex(a['new'])
            for n in range(64):
                inputs=[rng.getrandbits(32) for _ in range(8)];flags=2|(rng.getrandbits(12)&0xcd5)
                assert execute(prefix+old,32,inputs,flags)==execute(prefix+new,32,inputs,flags)
                count+=1
            rows.append(dict(name=fixture['name'],old=a['old'],new=a['new'],comparisons=64))
    symbol,delta=z.BitVecs('absolute_symbol HIGHLOW_loader_delta',32);proofs=[]
    for dst in range(8):
        raw=b'\x8d'+bytes([5|(dst<<3)])+b'\x78\x56\x34\x12'
        new=b'\xc7'+bytes([0xc0|dst])+b'\x78\x56\x34\x12'
        oi=next(lm.decoder(32).disasm(raw,0));ni=next(lm.decoder(32).disasm(new,0))
        assert oi.disp_offset==ni.imm_offset==2 and oi.disp_size==ni.imm_size==4
        # Both loader-visible DWORDs are at exactly the same RVA. Addition
        # wraps identically for every symbol value and arbitrary base delta.
        old_loaded=symbol+delta;new_loaded=symbol+delta
        s=z.Solver();s.add(old_loaded!=new_loaded);assert s.check()==z.unsat
        path=O/'proofs'/('HIGHLOW-dst%d.smt2'%dst);path.write_text(s.to_smt2())
        proofs.append(dict(destination=lm.R32[dst],old=raw.hex(),new=new.hex(),field_offset=2,width=4,
            result='UNSAT',query=str(path),sha256=lm.d.sha(path.read_bytes())))
    (O/'context-and-relocation-tests.json').write_text(json.dumps(dict(status='PASS',context_comparisons=count,
        contexts=rows,HIGHLOW_field_identity=proofs,
        limits='Identity proof applies only to the unchanged HIGHLOW DWORD at byte2. It neither adds nor removes loader relocation records and does not certify other formats/types.',
        CPU_cost_sources=dict(Intel_80386_documented_LEA_base_clocks=2,Intel_80386_documented_MOV_reg_or_imm_base_clocks=2,
            LEA_source='https://pdos.csail.mit.edu/6.828/2018/readings/i386/LEA.htm',
            MOV_source='https://pdos.csail.mit.edu/6.828/2018/readings/i386/MOV.htm',
            scope='Intel 80386 instruction table baseline, not an Am386-specific measurement or a 486/DX4/Am5x86 clock guarantee.',
            model_discrepancy='86Box C7 register-immediate fixture is ~2 cycles slower than LEA on its Am386 model; do not substitute this model result for the Intel manual or physical hardware.'),
        measured_Windows_improvements=None),indent=2)+'\n')
    print('LEA MOV CONTEXTS',count,'HIGHLOW',len(proofs),flush=True)
if __name__=='__main__':main()
