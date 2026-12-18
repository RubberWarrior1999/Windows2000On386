"""Once-selected equal-size encodings; no production VM or old-file writes.

Rebuild complete entry selectors with their original plans/helpers preserved.
386/UP gets native address encodings; 486+ retains the original instructions.
"""
import json,copy,struct
from pathlib import Path
import direct_386_backend as d
import build_interlocked_v34 as common
from pe_append_raw_v35 import Image
R=d.R;O=R/'installer-v42'

def main():
    assert not (O/'encodings.json').exists();(O/'user').mkdir(parents=True,exist_ok=True)
    current=json.loads((R/'reports/strength-v42/exhaustive/current-media.json').read_text());hashes={x['sha256'] for x in current['modules']}
    parent=json.loads((R/'installer-v35/user-atomics.json').read_text());nt=parent['ntdll_selection'];assert d.sha(Path(nt['path']).read_bytes())==nt['sha256'] and nt['sha256'] in hashes
    rows=[m for m in parent['modules'] if m['module'] in ('winhttp.dll','imm32.dll')]
    rows += [m for m in json.loads((R/'installer-v34/interlocked.json').read_text())['modules'] if m['module']=='kernel32.dll']
    assert len(rows)==4;results=[]
    for row in rows:
        assert row['sha256'] in hashes;raw=Path(row['path']).read_bytes();assert d.sha(raw)==row['sha256'];im=Image(raw);p=im.p;plans=copy.deepcopy(row['selected']);updates=[]
        for x in plans:
            old=bytes.fromhex(x['replacement_bytes']);new=None
            if old==bytes.fromhex('f03e0101'):new=bytes.fromhex('f0014100');kind='zero_disp8_replaces_redundant_DS'
            elif old==bytes.fromhex('f03e010190'):new=bytes.fromhex('f001442100');kind='SIB_zero_disp8_replaces_DS_and_executed_NOP'
            elif x['kind']=='exchange_function':
                assert len(old)==19 and old[10] in (0xf0,0x90) and old[11:]==bytes.fromhex('870139c090c20800')
                new=old[:11]+bytes.fromhex('87410039c0c20800');kind='XCHG_zero_disp8_absorbs_tail_NOP'
                assert old[10]==new[10] and old[16:]==new[16:],'Preserve LockPrefixTable slot and RET PC'
            if new is not None:
                assert len(old)==len(new)==x['window_size'];assert x['rva']&~4095==(x['rva']+len(new)-1)&~4095
                assert p.get_data(x['rva'],x['window_size']).hex()==x['window_bytes']
                updates.append(dict(rva=x['rva'],kind=kind,old_native_bytes=old.hex(),new_native_bytes=new.hex(),original_bytes=x['window_bytes'],
                    bytes_reused=1 if len(old)==4 or x['kind']=='exchange_function' else 2,NOPs_eliminated=1 if len(old)>4 else 0,
                    lock_prefix_retained=True,effective_segment='DS via ECX base, identical to previous explicit DS' if x['kind']!='exchange_function' else 'Existing ECX operand and LockPrefixTable slot preserved'))
                x['replacement_bytes']=new.hex();x.pop('patches',None);x['patches']=common.patches(x)
            elif 'patches' not in x:x['patches']=common.patches(x)
        assert updates
        state=im.reserve(4,4);status=im.reserve(4,4);flags=im.reserve(len(plans),4)
        entry=im.start+d.align(len(im.blob),16);code,_=common.selector(p,plans,entry,state,status,flags,nt,iat=row['ntprotect_iat'],resume=row['resume_entry_rva']);assert im.add(code,16)==entry
        binary=im.finish(entry=entry);q=d.pefile.PE(data=binary);out=O/'user'/(row['sha256'][:16]+'-'+row['module']);out.write_bytes(binary)
        # The source's entire original section contents remain byte-identical.
        # Only appended selector/state and ordinary PE size/checksum/entry fields change.
        newrow=dict(row,path=str(out),sha256=d.sha(binary),source_path=row['path'],source_sha256=row['sha256'],selected=plans,
            entry_rva=entry,state_rva=state,status_rva=status,flags_rva=flags,selector_size=len(code),checksum=q.OPTIONAL_HEADER.CheckSum,
            image_size=q.OPTIONAL_HEADER.SizeOfImage,updates=updates,old_selector_entry=row['entry_rva'],old_selector_retained_unreached=True)
        results.append(newrow);print(row['module'],len(updates),'sites',d.sha(binary),flush=True)
    assert sum(len(x['updates']) for x in results)==8
    affected={x['module'] for x in results}
    for name in ('ntoskrnl.exe','ntkrnlmp.exe'):
        m=json.loads((R/'installer-v41'/(name+'.manifest.json')).read_text())
        assert not any(x.get('header_guard') for x in m['items'] if x.get('module_name') in affected),'New exact module identity alias required'
    result=dict(iteration=42,status='BUILT_NOT_TESTED',modules=results,ntdll_selection=nt,kernel_changed=False,NTDLL_changed=False,
        sites=sum(len(x['updates']) for x in results),NOPs_eliminated=sum(y['NOPs_eliminated'] for x in results for y in x['updates']),
        bytes_reused=sum(y['bytes_reused'] for x in results for y in x['updates']),helpers_reintegrated=0,trampolines_eliminated=0,
        CPU_selection='Once per process/module, existing NTDLL family-3 mode and UP check; original bytes on 486 and above',
        original_versions_preserved=True,VM_modified=False,live_Windows_boot_tested=False,
        rejected_slow_encoding='67H-prefixed CALL, measured approximately 0.9 clocks slower than CALL+NOP; never applied')
    (O/'encodings.json').write_text(json.dumps(result,indent=2)+'\n')

if __name__=='__main__':main()
