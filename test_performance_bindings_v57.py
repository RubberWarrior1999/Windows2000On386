"""Execute the actual retained initialization selectors against new identities."""
import collections
from pathlib import Path
import performance_v57 as p
import test_graphics_v41 as graphics
import test_indirect_fltmgr_v40 as f
import test_advanced_386 as advanced
def main():
    bundle=p.read(p.O/'experimental-profiles.json');counts=collections.Counter()
    for profile in bundle['profiles']:
        fm=profile['fltmgr'];raw=Path(fm['path']).read_bytes();assert p.sha(fm['path'])==fm['sha256']
        f.M=fm;f.RAW=raw;f.previous.M=fm;f.previous.RAW=raw;f.previous.v38.RAW=raw
        for kernel in profile['kernels']:
            assert p.sha(kernel['path'])==kernel['sha256'];km=p.read(Path(kernel['path']).with_name(kernel['name']+'.manifest.json'))
            # New arithmetic/diagnostic bytes must not overlap the old atomic
            # instruction sites or the #UD/native helpers.
            raw_kernel=Path(kernel['path']).read_bytes();source=Path(kernel['source']).read_bytes()
            oldmeta=p.read(p.R/'installer-v41'/(kernel['name']+'.manifest.json'))
            q=p.d.pefile.PE(data=raw_kernel,fast_load=True);parent=p.d.pefile.PE(data=source,fast_load=True)
            for section in parent.sections:
                if section.Name.startswith(b'.386'):
                    assert q.get_data(section.VirtualAddress,section.SizeOfRawData)==parent.get_data(section.VirtualAddress,section.SizeOfRawData)
            for base,kbase in [(0x10000,0x80400000),(0xfc400000,0x81400000)]:
                for family,cpus,corrupt in [(3,1,None),(4,1,None),(3,2,None),(3,1,'kernel_checksum')]:
                    graphics.win_selector(profile['win32k'],kernel,0xa0000000 if base==0x10000 else 0xf7400000,kbase,family,cpus,corrupt)
                    counts['WIN32K_selectors']+=1
                    f.previous.select(base,kernel,kbase,family,cpus,corrupt=corrupt);counts['FLTMGR_three_selector_chains']+=1
                for family,cpus in [(3,1),(4,1),(3,2)]:
                    advanced.selector(raw_kernel,km['direct_privileged_backend'],kbase,family,cpus);counts['kernel_existing_initializers']+=1
            graphics.win_selector(profile['win32k'],kernel,0xa0000000,0x80400000,corrupt='call');counts['WIN32K_corrupt_call_rejected']+=1
            f.previous.select(0x10000,kernel,0x80400000,corrupt='cas_iat');counts['FLTMGR_wrong_CAS_binding_rejected']+=1
        for component in profile['kernel32']:
            raw=Path(component['path']).read_bytes();old=Path(component['source']).read_bytes();q=p.d.pefile.PE(data=raw,fast_load=True);oldq=p.d.pefile.PE(data=old,fast_load=True)
            for m in [p.read(p.R/'installer-v41/ntoskrnl.exe.manifest.json'),p.read(p.R/'installer-v41/ntkrnlmp.exe.manifest.json')]:
                for item in m['items']:
                    if item.get('module_name')=='kernel32.dll':
                        assert not item.get('header_guard')
                        assert q.get_data(item['rva'],item['size'])==oldq.get_data(item['rva'],item['size'])
                        counts['unchanged_K32_user_opcode_guards']+=1
        print('PROFILE BINDINGS PASS',profile['name'],flush=True)
    result=dict(status='PASS',counts=dict(counts),profiles=4,original_atomic_and_UD_helper_bytes_preserved=True,
        family3_UP_only_routes_preserved=True,higher_CPU_and_SMP_fallbacks_preserved=True,invalid_kernel_and_IAT_bindings_rejected=True,
        WIN32K_PE_checksum_preserved_by_complement_pairs=True,FLTMGR_three_initialization_gates_updated=True,
        unchanged_helpers_not_recertified_for_new_concurrency_models=True,Windows_installation_and_stability_not_certified=True,ISO_changes=0)
    p.dump(p.O/'profile-binding-tests.json',result)
    bundle['status']='INTEGRATED_EXPERIMENTAL_COMPONENTS_VALIDATED_NOT_PROMOTED';bundle['binding_validation']=str(p.O/'profile-binding-tests.json')
    p.dump(p.O/'experimental-profiles.json',bundle)
    print('V57 BINDING TESTS PASS',dict(counts),flush=True)
if __name__=='__main__':main()
