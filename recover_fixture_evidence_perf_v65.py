"""Recover only source-qualified, process-owned pages; never guess a stale PFN."""
import json,struct,subprocess,sys
from perf_storage_v59 import R,OUT as STORE,sha
from portable_arithmetic_proofs_v56 import dependency
from perf_storage_objects_v59 import Memory
from owned_transition_v60 import OwnedMemory
O=R/'reports/performance-v65'

def main(trial):
    folder=O/'windows'/('b'+str(trial));case=STORE/'windows'/('v65-consumer-b'+str(trial));build=json.loads((folder/'build.json').read_text());result=json.loads((folder/'result.json').read_text());phase=result['profile_workload_phase'];ram=(folder/'guest-ram.bin').read_bytes();pf=(case/'PAGEFILE.raw').read_bytes();kernel=Memory(ram,int(result['CR3'],16));ep=phase['EPROCESS'];assert kernel.d(ep+0x9c)==phase['values'][2]
    mem=OwnedMemory(ram,phase['CR3'],pf,int(result['CR3'],16),eprocess=ep)
    assert mem.read(phase['TEB']+0x20,8)==struct.pack('<II',phase['values'][2],phase['values'][3])
    cc=__import__('pathlib').Path(build['arguments'][0]);nm=cc.with_name('i686-w64-mingw32-nm.exe');text=subprocess.run([str(nm),'--defined-only',str(folder/'profile.exe')],capture_output=True,text=True,check=True,creationflags=0x08000000).stdout
    symbols={line.split()[-1]:int(line.split()[0],16) for line in text.splitlines() if len(line.split())==3};variables={name:mem.d(symbols['_'+name]) for name in ['used','failures','completed_A','completed_B','object','datum','code','increment']}
    assert variables['used']<=128
    raw=mem.read(symbols['_rows'],variables['used']*48);rows=[dict(zip('level rep order slot variant n count ms qpc cpu100'.split(),struct.unpack_from('<8I2Q',raw,i*48))) for i in range(variables['used'])]
    assert len(rows)==108 and all(x['count']==x['n'] and x['qpc']<2**63 for x in rows)
    pe=dependency('pefile').PE(str(folder/'profile.exe'));matches=[]
    for section in pe.sections:
        if section.Name.startswith((b'.text',b'.rdata')):
            at=pe.OPTIONAL_HEADER.ImageBase+section.VirtualAddress;expected=section.get_data()[:section.Misc_VirtualSize];live=mem.read(at,len(expected));matches.append(dict(section=section.Name.rstrip(b'\0').decode(),source_matches=live==expected,source_SHA256=__import__('hashlib').sha256(expected).hexdigest(),live_SHA256=__import__('hashlib').sha256(live).hexdigest()))
    private=mem.read(0x4200d55c,38);expected=bytearray.fromhex(build['blobs']['function_A']);expected[10:14]=(0x42001200).to_bytes(4,'little');expected[14:20]=bytes.fromhex(build['blobs']['window_B']);assert private==expected
    k=dependency('pefile').PE(str(R/'reports/performance-v62/active/kernel32.dll'));assert variables['increment']==0x7c57b5c0 and mem.read(variables['increment'],17)==k.get_data(0xb5c0,17)
    receipt=dict(trial=trial,RAM_SHA256=sha(folder/'guest-ram.bin'),PAGEFILE_SHA256=sha(case/'PAGEFILE.raw'),exe_SHA256=sha(folder/'profile.exe'),process_identity=phase,variables=variables,rows=rows,rdata_checks=matches,private_native_bytes_match=True,KERNEL32_original_17_bytes_match=True,private_IAT_slot=mem.d(0x42001200),scope='Owned final snapshot; normal rows recovered independently of the damaged log. Does not retrospectively certify file writes or every historical mapping.',all_rows_source_qualified=True,pages=mem.ownership_reads if hasattr(mem,'ownership_reads') else None,production_promoted=False)
    (folder/'RAM-recovery.json').write_text(json.dumps(receipt,indent=2));(folder/'rows-recovered.bin').write_bytes(raw);print('V65_OWNED_RAM_RECOVERY',trial,len(rows),variables,'rdata',matches,flush=True)

if __name__=='__main__':main(int(sys.argv[1]))
