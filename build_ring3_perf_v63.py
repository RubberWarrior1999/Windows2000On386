"""Exact-byte resident Ring 3 microbenchmark; changed fragment only is eight bytes."""
import json,struct
from perf_storage_v59 import R,sha
from build_checkpoint_probes_v58 import build
from portable_arithmetic_proofs_v56 import dependency
import synth_x86_perf_v61 as e
OUT=R/'reports/performance-v63'

def programs(unroll=16):
    prefix=bytes.fromhex('8d3401');suffix=bytes.fromhex('03ce8d34d103f0')
    old=prefix+bytes.fromhex('83e603f7de83e603')+suffix
    new=prefix+bytes.fromhex('f7de81e603000000')+suffix
    pro=e.s.d.asm('push ebp;push ebx;push esi;push edi;mov ebp,[esp+20];mov eax,[esp+24];mov ecx,eax;xor ecx,0x7ffffffe;mov edx,0x10203040;mov ebx,0x2468ace0;xor edi,edi',0)
    tail=e.s.d.asm('xor eax,ecx;xor eax,esi;pop edi;pop esi;pop ebx;pop ebp;ret',0)
    rows=[]
    for name,body in [('A0',old),('A1',old),('B',new)]:
        code=pro+body*unroll+b'\x4d'
        code+=b'\x0f\x85'+struct.pack('<i',len(pro)-(len(code)+6))+tail
        rows.append(dict(name=name,code=code.hex(),body=body.hex(),loop_offset=len(pro),unroll=unroll))
    return rows

def main():
    dest=OUT/'ring3';dest.mkdir(exist_ok=False)
    e.OUT=OUT;rows=programs();proof=e.prove(bytes.fromhex(rows[0]['body']),bytes.fromhex(rows[2]['body']))
    assert proof['proved']
    header=R/'ring3_fragments_v63.h'
    header.write_text('/* Generated from the exact active KERNEL32 context. */\n'+''.join('static const BYTE code_'+r['name']+'[]={'+','.join('0x'+r['code'][i:i+2] for i in range(0,len(r['code']),2))+'};\n' for r in rows))
    manifest=build(R/'ring3_bench_perf_v63.c',dest/'ring3.exe',['-lkernel32'])
    pe=dependency('pefile').PE(str(dest/'ring3.exe'))
    k=dependency('pefile').PE(str(R/'reports/performance-v62/active/kernel32.dll'))
    exports={s.name.decode() for s in k.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
    imports={d.dll.decode():[x.name.decode() for x in d.imports] for d in pe.DIRECTORY_ENTRY_IMPORT}
    assert {n.lower() for n in imports}=={'kernel32.dll'}
    assert all(n in exports for names in imports.values() for n in names)
    manifest.update(programs=rows,proof=proof,header_SHA256=sha(header),imports=imports,
        region_alignment=4096,entry_offset=256,CPU_isa='386',Ring=3,IF_not_disabled=True,
        unroll=16,outer_iterations=[64,256,1024,4096,16384,65536],repetitions=3,
        per_level_orders=['A0 A1 A1 A0','A0 B B A0','B A0 A0 B'],
        excludes_disk_allocations_and_report_writes_from_timing=True,
        constant_common_call_setup_and_return_overhead_included=True,global_API_speedup_claim=False)
    (dest/'build.json').write_text(json.dumps(manifest,indent=2));print('BUILT_V63_RING3',manifest['exe_sha256'],proof['result'])

if __name__=='__main__':main()
