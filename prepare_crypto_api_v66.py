"""Bound a legitimate memory-store comparison to existing source and certificate."""
import json
import subprocess
from pathlib import Path
from perf_storage_v59 import R,sha
from storage_budget_v66 import OUT,admit
from build_checkpoint_probes_v58 import build
from portable_arithmetic_proofs_v56 import dependency


def main():
    admit(8<<20,'small');out=OUT/'crypto-api';out.mkdir(exist_ok=False)
    certificate=R/'reports/cab-chains-v43/full-extraction/me/before/WIN_9/wfc.cer'
    assert sha(certificate)=='635b36c837f7647ae366916c23780c6c57b21d2b69dffc4be930e39bf8f7181d'
    header=R/'certificate_bytes_v66.h';assert not header.exists()
    header.write_text('static const BYTE certificate_bytes[]={'+','.join('0x%02x'%b for b in certificate.read_bytes())+'};\n')
    source=R/'guest_crypto_api_v66.c';text=source.read_text()
    previous=R/'guest_msvcrt_integration_v66_r4.c';manifest=json.loads((OUT/'msvcrt-integration-r4/build.json').read_text())
    assert sha(previous)==manifest['source_sha256']
    native=previous.read_text().split('static BYTE event_buffer[65536];')[1].split('#include "stability_msvcrt_v66.h"')[0]
    native='static BYTE event_buffer[65536];'+native
    native=native.replace('B66MRBT','B66CRBT').replace('0x66c1ea02','0x66c1ea06')
    text+=native+r'''
void WINAPI start(void){
    char windows[260];DWORD variant;FILETIME c,e,k,u;
    SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX|SEM_NOOPENFILEERRORBOX);
    v66_phase[0]=0x66a0d00d;v66_phase[1]=1;v66_phase[2]=GetCurrentProcessId();v66_phase[3]=GetCurrentThreadId();
    __asm__ volatile("movl %%fs:0x18,%0":"=r"(v66_phase[4]));
    GetProcessTimes(GetCurrentProcess(),&c,&e,&k,&u);v66_phase[5]=c.dwLowDateTime;v66_phase[6]=c.dwHighDateTime;
    v66_phase[10]=VirtualLock((void*)v66_phase,sizeof(v66_phase))&&VirtualLock(v66_rows,sizeof(v66_rows));
    GetWindowsDirectoryA(windows,260);boot_state(windows[0]);crypto=GetModuleHandleA("crypt32.dll");
    v66_rows[0][2]=(DWORD)crypto;v66_rows[0][4]=0x7c740000;v66_rows[0][5]=(DWORD)crypto+0xd56a;
    if((DWORD)crypto!=0x7c740000){failures++;checkpoint(3);ExitProcess(95);}
    for(variant=0;variant<2;variant++){
        if(!template(variant)){failures++;checkpoint(3);ExitProcess(94);}
        v66_rows[0][10+variant]=fnv((BYTE*)crypto+0xd56a,6);
        contexts(variant);stores(variant);concurrency();
        if(!variant)checkpoint(2);
    }
    if(!boot_second){boot_can_reboot=boot_stamp();if(!boot_can_reboot)failures++;checkpoint(4);}
    else{
        DWORD stop,boot;event_records(&stop,&boot);v66_phase[11]=stop;v66_phase[12]=boot;
        if(stop>boot_marker[1]&&boot>stop)v66_phase[15]=1;else failures++;
        checkpoint(3);
    }
    if(!template(0))failures++;
    if(shutdown_privilege()&&ExitWindowsEx(boot_second?EWX_SHUTDOWN:EWX_REBOOT,0))ExitProcess(0);
    v66_phase[9]=GetLastError();failures++;checkpoint(5);for(;;)Sleep(1000);
}
'''
    combined=R/'guest_crypto_api_campaign_v66.c';assert not combined.exists();combined.write_text(text)
    result=build(combined,out/'probe.exe',['-lkernel32','-ladvapi32','-luser32','-lcrypt32']);cc=Path(result['arguments'][0])
    raw=subprocess.run([str(cc.with_name('i686-w64-mingw32-nm.exe')),'--defined-only',str(out/'probe.exe')],capture_output=True,text=True,check=True,creationflags=0x08000000).stdout
    names={line.split()[-1]:int(line.split()[0],16) for line in raw.splitlines() if len(line.split())==3}
    p=dependency('pefile').PE(str(out/'probe.exe'))
    from cleanup_media_perf_v62 import KEEP
    from recover_windows_v57x import FAT16
    fs=FAT16(KEEP);imports={}
    try:
        crypto_source=fs.content('/WINNT.1/SYSTEM32/CRYPT32.DLL')
        assert __import__('hashlib').sha256(crypto_source).hexdigest()=='a2c3201f1d6a04ef3e7ad39935c236d84fdd0e27b3aa71fa68224efdd6e1c6e8'
        for d in p.DIRECTORY_ENTRY_IMPORT:
            name=d.dll.decode();exports={e.name.decode() for e in dependency('pefile').PE(data=fs.content('/WINNT.1/SYSTEM32/'+name)).DIRECTORY_ENTRY_EXPORT.symbols if e.name}
            imports[name]=[i.name.decode() for i in d.imports];assert set(imports[name])<=exports
    finally:fs.close()
    cp=dependency('pefile').PE(data=crypto_source)
    body=cp.get_data(0xd55c,38);assert body[14:20].hex()=='8d460c50ffd7'
    alternative=body[:14]+bytes.fromhex('8d4e0cf0ff01')+body[20:]
    result.update(imports=imports,phase_VA=names['_v66_phase'],rows_VA=names['_v66_rows'],ready_PC=names['_v66_checkpoint_ready'],
                  ready_bytes=p.get_data(names['_v66_checkpoint_ready']-p.OPTIONAL_HEADER.ImageBase,32).hex(),
                  fields=json.loads((OUT/'msvcrt-integration-r4/build.json').read_text())['fields'],
                  final_native_shutdown_required=True,system_DLLs_modified=False,private_process_COW_only=True,
                  production_promoted=False,admission='Diagnostic comparison only; global ownership and exception gates remain open',
                  source_SHA256=sha(source),certificate_source=str(certificate),certificate_SHA256=sha(certificate),
                  certificate_header_SHA256=sha(header),original_CRYPT32_SHA256=__import__('hashlib').sha256(crypto_source).hexdigest(),
                  profile_targets=[dict(VA=0x7c74d56a,bytes=bytes.fromhex('8d460c50ffd7').hex(),id=66)],
                  additional_live_windows=[dict(VA=0x7c74d55c,phase_bytes={'2':body.hex(),'3':alternative.hex(),'4':alternative.hex()},name='CRYPT32-owned-function'),
                                           dict(VA=0x7c753577,phase_bytes={str(n):cp.get_data(0x13577,11).hex() for n in (2,3,4)},name='CRYPT32-unchanged-cold-tail')],
                  source_API_documentation=['https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certduplicatecertificatecontext',
                                            'https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certclosestore'])
    (out/'build.json').write_text(json.dumps(result,indent=2));print('CRYPTO_API_COMPARISON_BUILT',result['exe_sha256'],flush=True)


if __name__=='__main__':main()
