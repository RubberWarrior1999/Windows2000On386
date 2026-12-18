"""Prepare one exact-installed-source diagnostic, never a system DLL patch."""
import json
import subprocess
from pathlib import Path
from build_checkpoint_probes_v58 import build
from portable_arithmetic_proofs_v56 import dependency
from recover_windows_v57x import FAT16
from v67_common import BASE,OUT,R,admit,sha


def main():
    out=OUT/'installed-msvcrt-functional'
    assert not out.exists()
    admit(8<<20)
    out.mkdir()
    candidate_path=OUT/'installed-msvcrt-fullstate-adaptation/candidate.json'
    proofs=[OUT/'installed-msvcrt-adaptation-contract/contract.json',
            OUT/'installed-msvcrt-entry-audit/audit.json',
            OUT/'installed-msvcrt-memory-composition/composition.json']
    for p in proofs:
        certificate=json.loads(p.read_text())
        bound=certificate['adaptation']['candidate_SHA256'] if p.name=='contract.json' else certificate['candidate_SHA256']
        assert bound==sha(candidate_path)
    fs=FAT16(BASE/'disk.img')
    try:raw=fs.content('/WINNT.1/SYSTEM32/MSVCRT.DLL')
    finally:fs.close()
    import hashlib
    assert hashlib.sha256(raw).hexdigest()=='0a94de325d750e80463ea40e2731177f0f192fd1d7ce5807b185bb34f62af3f3'
    pe=dependency('pefile').PE(data=raw)
    candidate=json.loads(candidate_path.read_text());new=bytes.fromhex(candidate['code']);old=pe.get_data(0x1f14,115);cold=pe.get_data(0x120b3,66)
    h=R/'installed_msvcrt_bytes_v67.h';assert not h.exists()
    h.write_text('/* Exact installed0a94 source; generated proposed bytes, no DLL output. */\n'+''.join('static const BYTE '+name+'[]={'+','.join('0x%02x'%b for b in data)+'};\n' for name,data in [('installed_old',old),('installed_new',new),('installed_cold',cold)]))
    source=R/'guest_installed_msvcrt_functional_v67.c'
    result=build(source,out/'probe.exe',['-lkernel32','-ladvapi32','-luser32','-Xlinker','--stack','-Xlinker','2097152,65536'])
    cc=Path(result['arguments'][0]);nm=subprocess.run([str(cc.with_name('i686-w64-mingw32-nm.exe')),'--defined-only',result['executable']],capture_output=True,text=True,check=True,creationflags=0x08000000).stdout
    syms={s.split()[-1]:int(s.split()[0],16) for s in nm.splitlines() if len(s.split())==3}
    payload=dependency('pefile').PE(result['executable']);md=dependency('capstone').Cs(dependency('capstone').CS_ARCH_X86,dependency('capstone').CS_MODE_32)
    start=syms['_capture_mapper'];assembly=list(md.disasm(payload.get_data(start-payload.OPTIONAL_HEADER.ImageBase,200),start))
    ret=next(i for i,x in enumerate(assembly) if x.mnemonic=='ret');assembly=assembly[:ret+1]
    call=next(i for i,x in enumerate(assembly) if x.mnemonic=='call')
    assert assembly[call+1].mnemonic=='pushfd' and assembly[call+2].mnemonic=='pushal'
    assert bytes(assembly[-4].bytes)==bytes.fromhex('83c454')
    (out/'capture-wrapper-disassembly.json').write_text(json.dumps([dict(VA=i.address,bytes=i.bytes.hex(),text=i.mnemonic+' '+i.op_str) for i in assembly],indent=2))
    parent=json.loads((OUT/'original-boot/run12/build.json').read_text())
    result.update(family='public-api-diagnostic',
                  fields=['id','kind','n','mismatches']+['field'+str(i) for i in range(4,31)]+['record_crc'],
                  phase_VA=syms['_v66_phase'],ready_VA=syms['_v67_ready'],rows_VA=syms['_v66_rows'],
                  extra_files=[],source_headers=[dict(path=str(h),SHA256=sha(h))],owned_process_names=['b43probe.exe'],
                  readiness_magic=0x67c0ffee,expected_phases=[2,4,3],power_transition_phases=[3],
                  has_timed_work=False,diagnostic_continue_on_error=True,wall_budget_seconds=2400,
                  kernel_live_windows=parent['kernel_live_windows'],expected_timer_period=200,
                  additional_live_windows=[dict(name='installed CRT mapper hot',VA=0x78001f14,phase_bytes={'2':old.hex(),'4':new.hex(),'3':old.hex()}),
                                           dict(name='installed CRT retained cold',VA=0x780120b3,phase_bytes={str(p):cold.hex() for p in [2,4,3]})],
                  source_reference_SHA256=parent['source_reference_SHA256'],prepared_only=True,
                  system_DLLs_modified=False,code_alternatives_applied_only_in_owned_process=True,
                  timing_measurements=False,global_optimization_admitted=False,
                  durable_journal='/B67ICF21.BIN',journal_record_bytes=128,journal_max_records=32,
                  variants=[0,1],direct_cases_per_variant=516,public_API_cases_per_variant=32,
                  concurrent_threads_per_variant=4,calls_per_thread=1024,repair_cases_per_variant=2,
                  installed_source_SHA256=hashlib.sha256(raw).hexdigest(),candidate_SHA256=sha(candidate_path),
                  prerequisite_proofs={str(p):sha(p) for p in proofs},
                  coverage_scope='One cold process. Only committed private consumer stacks and legitimate API/helper entries. Code-fetch AV repair, first instruction TF and thread-local x87 tests. Not all guard/data faults, arbitrary indirect entries, external PDB, system integration or profitability.',
                  decision='Finite functional diagnostic; retain negatives. No timing or admission if ownership/recovery/debug checks fail.',
                  measurement_profile_intent='Run16-qualified private waitstate1 configuration; protected baseline unchanged')
    (out/'guest-source.c').write_bytes(source.read_bytes());(out/'bytes-header.h').write_bytes(h.read_bytes())
    (out/'build.json').write_text(json.dumps(result,indent=2));print('INSTALLED_MSVCRT_FUNCTIONAL_PREPARED',result['exe_sha256'])
    return result


if __name__=='__main__':main()
