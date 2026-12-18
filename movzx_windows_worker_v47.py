"""Start the isolated probe before interactive logon, on test disks only."""
import json
import struct
from pathlib import Path
import direct_386_backend as d
from pe_append_raw_v35 import Image
from prepare_movzx_windows_v47 import ROOT,install,FAT16,digest


def main():
    for name in ['386','486']:
        vm=ROOT/name;disk=vm/'disk.img';plan=json.loads((vm/'plan.json').read_text())
        result=json.loads((d.R/'reports'/('win2000-movzx-v47-windows-'+name)/'result.json').read_text())
        assert result['elapsed_seconds']==900
        fs=FAT16(disk);raw=fs.content('/WINNT.1/SYSTEM32/WINLOGON.EXE');fs.close();im=Image(raw);p=im.p
        imports={i.name.decode():i.address-p.OPTIONAL_HEADER.ImageBase for desc in p.DIRECTORY_ENTRY_IMPORT for i in desc.imports if i.name}
        state=im.reserve(1024,16);names={n:im.add(n.encode()+b'\0',1) for n in ['kernel32.dll','GetWindowsDirectoryA','CreateProcessA']}
        entry=im.start+d.align(len(im.blob),16);iat=lambda n:imports[n]
        code=f'''pushfd;pushad;call anchor;anchor:pop ebx;sub ebx,anchor;lea esi,[ebx+{state}];
        lea eax,[esi+4];push eax;push 0;push 0;lea eax,[ebx+worker];push eax;push 0;push 0;call dword ptr [ebx+{iat('CreateThread')}];
        test eax,eax;jz entryfail;push eax;call dword ptr [ebx+{iat('CloseHandle')}];jmp resume;
        entryfail:mov dword ptr [esi],0x47b0bad1;
        resume:popad;popfd;jmp {p.OPTIONAL_HEADER.AddressOfEntryPoint};
        worker:push ebx;push esi;push edi;push ebp;call here;here:pop ebx;sub ebx,here;lea esi,[ebx+{state}];
        push 30000;call dword ptr [ebx+{iat('Sleep')}];mov dword ptr [esi],0x47b00001;
        lea eax,[ebx+{names['kernel32.dll']}];push eax;call dword ptr [ebx+{iat('GetModuleHandleA')}];test eax,eax;jz fail;mov ebp,eax;'''
        for off,api in [(0x40,'GetWindowsDirectoryA'),(0x44,'CreateProcessA')]:
            code+=f'''lea eax,[ebx+{names[api]}];push eax;push ebp;call dword ptr [ebx+{iat('GetProcAddress')}];test eax,eax;jz fail;mov [esi+{off}],eax;'''
        code+='''lea eax,[esi+0x100];push 260;push eax;call dword ptr [esi+0x40];cmp eax,3;jb fail;'''
        filename=b'B47PROBE.EXE\0'
        for off in range(0,len(filename),4):
            part=filename[off:off+4];code+=f'mov { {1:"byte",2:"word",4:"dword"}[len(part)] } ptr [esi+{0x103+off}],{int.from_bytes(part,"little")};'
        code+=f'''lea edi,[esi+0x300];xor eax,eax;mov ecx,21;cld;rep stosd;mov dword ptr [esi+0x300],68;
        lea eax,[esi+0x344];push eax;lea eax,[esi+0x300];push eax;push 0;push 0;push 0;push 0;push 0;push 0;lea eax,[esi+0x100];push eax;push 0;call dword ptr [esi+0x44];
        test eax,eax;jz fail;push dword ptr [esi+0x344];call dword ptr [ebx+{iat('CloseHandle')}];push dword ptr [esi+0x348];call dword ptr [ebx+{iat('CloseHandle')}];
        mov dword ptr [esi],0x47b0d00d;jmp done;
        fail:mov dword ptr [esi],0x47b0bad0;
        done:pop ebp;pop edi;pop esi;pop ebx;xor eax,eax;ret 4;'''
        binary=d.asm(code,entry);im.add(binary,16);patched=im.finish(entry=entry)
        (vm/'winlogon.before').write_bytes(raw);(vm/'winlogon.worker').write_bytes(patched)
        install(disk,'/WINNT.1/SYSTEM32/WINLOGON.EXE',patched)
        install(disk,'/B47PROBE.EXE',(ROOT/'B47PROBE.EXE').read_bytes())
        manifest=dict(source_sha256=d.sha(raw),output_sha256=d.sha(patched),state_rva=state,entry_rva=entry,
                      imports_unchanged=True,production_disk_modified=False,pre_interactive_logon_probe=True,
                      code=code,original_entry=p.OPTIONAL_HEADER.AddressOfEntryPoint)
        (vm/'worker.json').write_text(json.dumps(manifest,indent=2)+'\n')
        print('Installed isolated pre-logon probe',name,flush=True)


if __name__=='__main__':main()
