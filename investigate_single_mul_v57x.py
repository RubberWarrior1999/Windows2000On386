"""Independent source/RVA checks for the other exact NT MUL diagnostics; no integration."""
import gc,hashlib,json,random
from pathlib import Path
from portable_arithmetic_proofs_v56 import dependency
R=Path(__file__).resolve().parent;O=R/'reports/performance-v57/extension';OUT=O/'single-MUL-other-kernels';OUT.mkdir(exist_ok=True)

def main():
    uc=dependency('unicorn');x=__import__('unicorn.x86_const',fromlist=['*']);pefile=dependency('pefile');randomizer=random.Random(57386)
    reference=json.loads((R/'reports/performance-v57/diagnostic-variants.json').read_text());single=next(v for v in reference['variants'] if v['name']=='single-MUL')
    qualified=json.loads((R/'reports/performance-v57/emulator-MUL-source.json').read_text());exe=R/'emulator52/86Box.exe'
    assert hashlib.sha256(exe.read_bytes()).hexdigest()=='3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9'
    rows=[];registers=['eax','ecx','edx','ebx','esp','ebp','esi','edi'];ids={r:getattr(x,'UC_X86_REG_'+r.upper()) for r in registers}
    for source in json.loads((R/'reports/performance-v57/cross-project-MUL-presence.json').read_text())['sources']:
        findings=[f for f in source['findings'] if f.get('full46_byte_match')]
        if not findings:continue
        path=Path(source['path']);assert hashlib.sha256(path.read_bytes()).hexdigest()==source['sha256'];pe=pefile.PE(str(path),fast_load=True)
        for finding in findings:
            rva=finding['outer_rva'];original=pe.get_data(rva,46);replacement=bytes.fromhex(single['raw']);assert original==bytes.fromhex(reference['variants'][0]['raw'])
            results=[]
            for seed in range(3):
                initial={r:randomizer.getrandbits(32) for r in registers};initial['esp']=0x800800;flags=[0x202,0xed7,0x646][seed]
                pair=[]
                for blob in [original,replacement]:
                    machine=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_32);start=0x1000000+rva;page=start&~4095
                    machine.mem_map(page,8192);machine.mem_write(start,blob);machine.mem_map(0x800000,4096);stack=bytes((n*17+3)&255 for n in range(4096));machine.mem_write(0x800000,stack)
                    end=page+0x1800;machine.mem_write(initial['esp'],end.to_bytes(4,'little'))
                    for reg,value in initial.items():machine.reg_write(ids[reg],value)
                    machine.reg_write(x.UC_X86_REG_EFLAGS,flags);machine.emu_start(start,end,count=2000000)
                    assert machine.reg_read(x.UC_X86_REG_EIP)==end
                    pair.append(dict(registers={r:machine.reg_read(rid) for r,rid in ids.items()},flags=machine.reg_read(x.UC_X86_REG_EFLAGS),live_stack=bytes(machine.mem_read(initial['esp']+4,0x7fc)).hex()))
                    del machine;gc.collect()
                assert pair[0]==pair[1],(source['project'],hex(rva),seed);results.append(pair[0])
            row=dict(project=source['project'],source=str(path),source_sha256=source['sha256'],outer_rva=rva,inner_rva=finding['inner_rva'],original_hex=original.hex(),single_MUL_hex=replacement.hex(),bytes=46,
                independent_full_routine_context_pairs=len(results),results=results,normal_MUL_attempts_old=65536,normal_MUL_attempts_new=1,
                coverage_loss='Only the first multiply is tested. Historical failures in later repetitions are no longer detected.',
                profile_scope='Research only: exact86Box5.2 SHA, interpreter, previously verified CPU model configurations; never inferred from D1',
                qualified_emulator_sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),foreign_offsets_or_integration_certificates_imported=False,
                all_local_entries_closed=False,local_COW_concurrency_boot_and_stability_certified=False,CPU_costs_imported=False,
                native_hardware_qualified=False,strict_original_preserved=True,source_binary_modified=False,integration_approved=False)
            (OUT/(source['sha256']+'.json')).write_text(json.dumps(row,indent=2));rows.append(row);print('SINGLE-MUL LOCAL ROUTINE PASS',source['project'],hex(rva),'3 source-specific pairs; integration pending',flush=True)
    result=dict(status='SOURCE_SPECIFIC_SINGLE_MUL_RESEARCH_COMPLETE_NOT_INTEGRATION',kernels=rows,source_specific_full_routine_pairs=sum(x['independent_full_routine_context_pairs'] for x in rows),
        source_model_evidence=str(R/'reports/performance-v57/emulator-MUL-source.json'),formal_success_contract=str(R/'reports/performance-v57/diagnostic-variants.json'),
        other_CPU_tests_exempted=False,unknown_hardware_keeps_original=True,Win9x_related_USE16_ABI_requires_separate_local_study=True,
        costs_inherited=False,integrations=0,ISO_changes=0)
    (O/'single-MUL-other-kernels.json').write_text(json.dumps(result,indent=2));print('OTHER-KERNEL SINGLE-MUL RESEARCH',len(rows),'exact local kernels')
if __name__=='__main__':main()
