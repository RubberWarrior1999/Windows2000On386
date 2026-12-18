"""Compose actual experimental component sets and retain checksum bindings."""
import copy,struct
from pathlib import Path
import performance_v57 as p
from inspect_constant_sites_v56 import rooted_index
from entry_closure_v57 import reference_closure
from build_arithmetic_components_v57 import checksum
ROOT=p.R/'installer-v57-performance-lab'
def main():
    assert p.read(p.O/'arithmetic-component-tests.json')['status']=='PASS'
    assert p.read(p.O/'arithmetic-faults/tests.json')['status']=='PASS'
    assert p.read(p.O/'diagnostic-tests.json')['status']=='PASS'
    assert p.read(p.O/'diagnostic-costs/results.json')['status']=='PASS'
    assert p.read(p.O/'diagnostic-faults/tests.json')['status']=='PASS'
    arithmetic=p.read(p.O/'arithmetic-components.json');diag=p.read(p.O/'diagnostic-variants.json');graphics=p.read(p.R/'installer-v41/graphics.json')
    old_driver=p.read(p.R/'installer-v41/fltmgr-indirect.json');win=next(x for x in graphics['modules'] if x['module']=='win32k.sys')
    assert p.sha(win['path'])==win['sha256'] and p.sha(old_driver['path'])==old_driver['sha256']
    # All existing source variants and code/data catalogs remain untouched.
    catalogs={name:p.read(p.R/'installer-v41'/(name+'.manifest.json')) for name in ['ntoskrnl.exe','ntkrnlmp.exe']}
    for m in catalogs.values():
        assert not any(x.get('module_name')=='fltmgr.sys' for x in m['items'])
        assert all(not x.get('header_guard') for x in m['items'] if x.get('module_name')=='kernel32.dll')
    # Audit modified diagnostic interiors against exact source bytes before any
    # specialized image is made; normal entry remains at the old outer RVA.
    closures={}
    for site in diag['sites']:
        source=Path(site['source']);raw=source.read_bytes();q=p.d.pefile.PE(data=raw);graph,*_=rooted_index(q,site['source_sha256'])
        lo=site['outer_rva'];hi=site['inner_rva']+28;owned={i.address:i for i in p.d.MD.disasm(q.get_data(lo,46),lo)}
        assert q.get_data(lo,46).hex()==site['original']
        original=bytes.fromhex(site['original'])
        changed={pc for pc,ins in owned.items() if any(bytes.fromhex(v['raw'])[pc-lo:pc-lo+ins.size]!=original[pc-lo:pc-lo+ins.size] for v in diag['variants'][1:])}-{lo,site['inner_rva']}
        closures[site['module']]=reference_closure(q,raw,graph,owned,changed)
    profile_rows=[]
    for name,variant in [('generic-original-diagnostic',None),('86box52-single-MUL',diag['variants'][1]),
        ('86box52-precomputed',diag['variants'][2]),('86box52-skip-test',diag['variants'][3])]:
        folder=ROOT/'profiles'/name;folder.mkdir(parents=True,exist_ok=True);kernels=[]
        for source_site in diag['sites']:
            module=source_site['module'];meta=copy.deepcopy(next(k for k in old_driver['accepted_kernels'] if k['name']==module))
            source=arithmetic['kernels'][0]['path'] if module=='ntoskrnl.exe' else source_site['source'];raw=bytearray(Path(source).read_bytes());q=p.d.pefile.PE(data=bytes(raw))
            at=source_site['outer_rva'];assert q.get_data(at,46).hex()==source_site['original']
            if variant:
                offset=q.get_offset_from_rva(at);raw[offset:offset+46]=bytes.fromhex(variant['raw'])
            raw=checksum(raw);path=folder/module;path.write_bytes(raw);q=p.d.pefile.PE(data=bytes(raw),fast_load=True);assert q.verify_checksum()
            meta.update(path=str(path),sha256=p.sha(path),checksum=q.OPTIONAL_HEADER.CheckSum,
                original_source_sha256=source_site['source_sha256'],source=str(source),diagnostic=variant['name'] if variant else 'original',
                arithmetic28_integrated=module=='ntoskrnl.exe',source_diagnostic_preserved=variant is None)
            kernels.append(meta)
        # WIN32K stores kernel checksum/complement pairs. Updating both words is
        # checksum-neutral, preserving its kernel-side module-identity guard.
        raw=bytearray(Path(win['path']).read_bytes());q=p.d.pefile.PE(data=bytes(raw),fast_load=True);winmeta=copy.deepcopy(win);pair_changes=[]
        for kernel in kernels:
            at=win['cas_extension']['checksum_pair_rvas'][kernel['name']];off=q.get_offset_from_rva(at);old=struct.unpack_from('<II',raw,off)
            assert old[0]^old[1]==0xffffffff
            struct.pack_into('<II',raw,off,kernel['checksum'],kernel['checksum']^0xffffffff)
            pair_changes.append(dict(rva=at,old=list(old),new=[kernel['checksum'],kernel['checksum']^0xffffffff]))
        assert q.OPTIONAL_HEADER.CheckSum==p.d.pefile.PE(data=bytes(raw),fast_load=True).generate_checksum()
        wpath=folder/'win32k.sys';wpath.write_bytes(raw);winmeta.update(path=str(wpath),sha256=p.sha(wpath),v57_checksum_pairs=pair_changes)
        # Retain all three FLTMGR initialization selectors with the new exact
        # kernel identities. No atomic/cold helper instruction is modified.
        fm=copy.deepcopy(old_driver);raw=bytearray(Path(old_driver['path']).read_bytes());q=p.d.pefile.PE(data=bytes(raw),fast_load=True);changes=[]
        parents=[old_driver,p.read(Path(old_driver['retained_v39_manifest'])),p.read(Path(old_driver['retained_v38_manifest']))]
        for old_kernel,kernel in zip(old_driver['accepted_kernels'],kernels):
            assert old_kernel['name']==kernel['name'];found=[]
            for parent in parents:
                for ins in p.d.MD.disasm(q.get_data(parent['entry_rva'],parent['selector_size']),parent['entry_rva']):
                    if ins.mnemonic=='cmp' and len(ins.operands)==2 and ins.operands[1].type==p.d.X86_OP_IMM and ins.operands[1].imm==old_kernel['checksum']:
                        assert ins.operands[0].type==p.d.X86_OP_MEM and ins.reg_name(ins.operands[0].mem.base)=='eax';found.append(ins)
            assert len(found)==3
            for ins in found:
                off=q.get_offset_from_rva(ins.address)+ins.imm_offset;struct.pack_into('<I',raw,off,kernel['checksum'])
                changes.append(dict(kernel=kernel['name'],rva=ins.address,field=ins.imm_offset,old=old_kernel['checksum'],new=kernel['checksum']))
        raw=checksum(raw);fpath=folder/'fltmgr.sys';fpath.write_bytes(raw);fq=p.d.pefile.PE(data=bytes(raw),fast_load=True)
        fm.update(path=str(fpath),sha256=p.sha(fpath),checksum=fq.OPTIONAL_HEADER.CheckSum,accepted_kernels=kernels,v57_identity_changes=changes)
        p.dump(folder/'fltmgr-indirect.json',fm);p.dump(folder/'win32k.json',winmeta)
        for kernel in kernels:
            meta=copy.deepcopy(catalogs[kernel['name']]);meta.update(output_sha256=kernel['sha256'],v57_profile=name,
                v57_parent_sha256=kernel['original_source_sha256'],v57_win32k_sha256=winmeta['sha256'],v57_kernel32_variants=arithmetic['kernel32'])
            p.dump(folder/(kernel['name']+'.manifest.json'),meta)
        record=dict(name=name,kernels=kernels,kernel32=arithmetic['kernel32'],win32k=winmeta,fltmgr=fm,
            profile_scope='Exact86Box5.2 SHA and interpreter configurations' if variant else 'Arithmetic experimental profile with original diagnostic; unknown hardware keeps this diagnostic',
            specialized=variant is not None,diagnostic_coverage=variant['diagnostic_coverage'] if variant else 'Original65536-MUL reliability diagnostic retained',
            target_CPUs=['am386-dx40','intel-dx2-66','intel-dx4-100','amd-am5x86-133','amd-am5x86-160'],
            higher_or_unrecognized_CPUs='Use the preserved source/strict profile; no inherited timing or exception',
            caller_ABI_and_success_state_preserved=True,other_CPU_tests_unchanged=True,
            deployment_requires_host_profile_guard=variant is not None,ISO_changes=0,production_promoted=False)
        p.dump(folder/'profile.json',record);profile_rows.append(record)
    result=dict(status='COMPONENTS_COMPOSED_PENDING_BINDING_TESTS',profiles=profile_rows,diagnostic_entry_closures=closures,
        strict_reference_preserved=True,active_ISO_unchanged=True,experimental_component_integration=True,production_promoted=False)
    p.dump(p.O/'experimental-profiles.json',result)
    print('V57 FOUR EXPERIMENTAL PROFILE SETS BUILT: arithmetic, diagnostic selection, WIN32K pairs and all3 FLTMGR bindings')
if __name__=='__main__':main()
