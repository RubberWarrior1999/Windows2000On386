"""Build actual Windows loader/ABI/API/fault/concurrency/timing consumer."""
import json,subprocess
from pathlib import Path
from perf_storage_v59 import R,sha
from storage_budget_v66 import OUT,admit
from build_checkpoint_probes_v58 import build
from portable_arithmetic_proofs_v56 import dependency
import validate_compact_v56 as v


def main():
    admit(8<<20,'small');out=OUT/'msvcrt-integration';out.mkdir(exist_ok=False)
    contract=json.loads((OUT/'msvcrt-contract-r2/contract.json').read_text());headers=[]
    for name,key,hashkey in [('original','source','source_SHA256'),('modified','alternative','alternative_SHA256')]:
        path=Path(contract[key]);assert sha(path)==contract[hashkey];p=dependency('pefile').PE(str(path));nodes=v.decode_function(p)
        specs=[(pc+offset,byte) for pc,i in sorted(nodes.items()) for offset,byte in enumerate(i.bytes)]
        headers.append('static const BYTE_SPEC '+name+'_bytes[]={'+','.join('{0x%x,0x%02x}'%x for x in specs)+'};')
    header=R/'msvcrt_live_bytes_v66.h';assert not header.exists();header.write_text('typedef struct {DWORD rva;BYTE value;} BYTE_SPEC;\n'+'\n'.join(headers)+'\n')
    manifest=build(R/'guest_msvcrt_integration_v66.c',out/'probe.exe',['-lkernel32'])
    cc=Path(manifest['arguments'][0]);result=subprocess.run([str(cc.with_name('i686-w64-mingw32-nm.exe')),'--defined-only',str(out/'probe.exe')],capture_output=True,text=True,check=True,creationflags=0x08000000)
    names={line.split()[-1]:int(line.split()[0],16) for line in result.stdout.splitlines() if len(line.split())==3}
    pe=dependency('pefile').PE(str(out/'probe.exe'));kernel=dependency('pefile').PE(str(R/'reports/performance-v62/active/kernel32.dll'))
    available={e.name.decode() for e in kernel.DIRECTORY_ENTRY_EXPORT.symbols if e.name};imports={}
    for desc in pe.DIRECTORY_ENTRY_IMPORT:
        assert desc.dll.decode().lower()=='kernel32.dll';imports[desc.dll.decode()]=[x.name.decode() for x in desc.imports];assert set(imports[desc.dll.decode()])<=available
    manifest.update(imports=imports,header_SHA256=sha(header),phase_VA=names['_v66_phase'],rows_VA=names['_v66_rows'],
        ready_PC=names['_v66_checkpoint_ready'],ready_bytes=pe.get_data(names['_v66_checkpoint_ready']-pe.OPTIONAL_HEADER.ImageBase,32).hex(),
        fields=['id','kind','n','mismatches']+['field'+str(i) for i in range(4,31)]+['record_crc'],
        extra_files=[dict(path='/B66ORIG.DLL',source=contract['source'],SHA256=contract['source_SHA256']),dict(path='/B66PATCH.DLL',source=contract['alternative'],SHA256=contract['alternative_SHA256'])],
        contract_SHA256=sha(OUT/'msvcrt-contract-r2/contract.json'),
        deployment='Two explicit private DLL paths; LoadLibrary applies real relocations and import binding; no System32 replacement',
        functional='65536 words, full GPR/raw EFLAGS after actual MOV/ADD caller; four4096-case Windows threads',
        exceptions='Transparent code-entry and cold-tail fetch repair, TF single-step after resumed real helper instruction',
        public_API='_controlfp and_control87 four rounding modes each; real x87 control word restored',
        timing='36 rows: 3loads64/256/1024,6ABBA/BAAB plus6A/A each; identical timed loop and page offset, elapsed QPC ticks',
        system_DLLs_modified=False,production_promoted=False)
    (out/'build.json').write_text(json.dumps(manifest,indent=2));print('V66_MSVCRT_WINDOWS_BUILT',manifest['exe_sha256'],flush=True)


if __name__=='__main__':main()
