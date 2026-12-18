"""Disposable Windows component workload; no mutation of retained disks/ISOs."""
import argparse,inspect,json,struct,subprocess,sys,shutil
from pathlib import Path
from contracts_v61 import OUT,put
from active_helpers_v58 import R,read,sha
from dxt_shared_v61 import candidate
from pe_append_raw_v35 import Image,checksum
from prepare_movzx_windows_v47 import locked_copy,install,FAT16,digest,NT4
import build_user_atomics_v35 as builder
import direct_386_backend as d
LAB=OUT/'DXTMSFT/windows-frequency'

def build():
    LAB.mkdir(exist_ok=True);inv,h,im,iat,identity,old,new=candidate();sites=sorted([s for s in inv['sites'] if s['helper']==h['id']],key=lambda s:s['rva'])
    source=Path(im['path']).read_bytes();image=Image(source);counts=image.reserve(57*4,4);code_at=image.start+d.align(len(image.blob),16)
    text=inspect.getsource(builder.helper);text=text.replace("'native:','pop eax'",f"'native:','pushfd','lock inc dword ptr [eax+{counts+55*4}]','popfd','pop eax'").replace("'relay:',",f"'relay:','pushfd','lock inc dword ptr [eax+{counts+56*4}]','popfd',")
    assert 'lock inc' in text;ns=dict(builder.__dict__);exec(compile(text,'DXT-counters-lab-only','exec'),ns);body,_=ns['helper']('InterlockedIncrement',iat,code_at);assert image.add(body,16)==code_at
    wrappers=[]
    for n,site in enumerate(sites):
        at=image.start+d.align(len(image.blob),16);text=f'pushfd;push eax;call anchor;anchor:pop eax;sub eax,{at+7};lock inc dword ptr [eax+{counts+4*n}];pop eax;popfd;jmp {code_at}';raw=d.asm(text,at);assert image.add(raw,16)==at
        anchor=next(i for i in d.MD.disasm(raw,at) if i.mnemonic=='pop').address;assert anchor==at+7
        wrappers.append((at,raw))
        image.patches.append((site['rva'],b'\xe8'+struct.pack('<i',at-site['rva']-5)+b'\x90'))
    instrumented=bytearray(image.finish());pe=d.pefile.PE(data=bytes(instrumented));retired_relocations=[];replaced_immediates={s['rva']+2 for s in sites}
    for block in getattr(pe,'DIRECTORY_ENTRY_BASERELOC',[]):
        for entry in block.entries:
            if entry.type==3 and entry.rva in replaced_immediates:
                struct.pack_into('<H',instrumented,entry.struct.get_file_offset(),entry.struct.Data&0xfff);retired_relocations.append(entry.rva)
    struct.pack_into('<I',instrumented,pe.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'),checksum(bytes(instrumented)))
    instrumented=bytes(instrumented);(LAB/'DXTMSFT.DLL').write_bytes(instrumented)
    program=r'''#define COBJMACROS
#include <windows.h>
#include <objbase.h>
static HANDLE output;
static char mm_log_path[MAX_PATH],mm_cow_path[MAX_PATH];
static void system_path(char *out,const char *name) { char windows[MAX_PATH];unsigned i=0;GetWindowsDirectoryA(windows,MAX_PATH);out[0]=windows[0];out[1]=':';out[2]='\\';while(name[i]){out[3+i]=name[i];i++;}out[3+i]=0; }
static void text(const char *s) { DWORD n=0,w; while(s[n])n++; WriteFile(output,s,n,&w,0); }
static void hex(DWORD v) { char b[11]; unsigned i;b[0]='0';b[1]='x';for(i=0;i<8;i++)b[2+i]="0123456789abcdef"[(v>>(28-4*i))&15];b[10]=0;text(b); }
static void snapshot(HMODULE m,const char* phase) { unsigned i;volatile DWORD *p=(volatile DWORD*)((BYTE*)m+COUNTS);text(phase);for(i=0;i<57;i++){text(" ");hex(p[i]);}text("\r\n"); }
typedef HRESULT (WINAPI *GETCLASS)(REFCLSID,REFIID,LPVOID*);
typedef HRESULT (WINAPI *DXT_COINIT_FN)(LPVOID);
typedef HRESULT (WINAPI *RESOLVECLASS)(LPCOLESTR,LPCLSID);
void WINAPI start(void) {
 const WCHAR *ids[]={L"DXImageTransform.Microsoft.Alpha",L"DXImageTransform.Microsoft.Blur",L"DXImageTransform.Microsoft.Matrix",L"DXImageTransform.Microsoft.Gradient",L"DXImageTransform.Microsoft.BasicImage"};
 unsigned i,j;HMODULE m,ole;GETCLASS get;DXT_COINIT_FN coinit;RESOLVECLASS resolveclass;HRESULT hr;CLSID clsid;IClassFactory *factory;IUnknown *object;
 system_path(mm_log_path,"DXT61.TXT");system_path(mm_cow_path,"DXT62COW.BIN");
 output=CreateFileA(mm_log_path,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);
 if(output==INVALID_HANDLE_VALUE)ExitProcess(1);
 text("DXT61 component workload, 32 create/release operations per available class\r\nPID ");hex(GetCurrentProcessId());text("\r\n");
 FlushFileBuffers(output);mm_tests();text("Loading OLE32\r\n");FlushFileBuffers(output);
 ole=LoadLibraryA("OLE32.DLL");if(!ole){text("OLE_LOAD_FAILED ");hex(GetLastError());text("\r\n");goto done;}
 coinit=(DXT_COINIT_FN)GetProcAddress(ole,"CoInitialize");resolveclass=(RESOLVECLASS)GetProcAddress(ole,"CLSIDFromProgID");if(!coinit||!resolveclass)goto done;
 hr=coinit(0);text("CoInitialize ");hex(hr);text("\r\n");m=LoadLibraryA("DXTMSFT.DLL");text("module_base ");hex((DWORD)m);text("\r\n");if(!m)goto done;
 get=(GETCLASS)GetProcAddress(m,"DllGetClassObject");if(!get)goto done;snapshot(m,"before");
 for(i=0;i<5;i++){hr=resolveclass(ids[i],&clsid);text("class ");hex(i);text(" resolve ");hex(hr);text("\r\n");if(FAILED(hr))continue;
  factory=0;hr=get(&clsid,&IID_IClassFactory,(void**)&factory);text("factory ");hex(hr);text("\r\n");if(FAILED(hr)||!factory)continue;
  for(j=0;j<32;j++){object=0;hr=IClassFactory_CreateInstance(factory,0,&IID_IUnknown,(void**)&object);if(SUCCEEDED(hr)&&object)IUnknown_Release(object);else break;}
  text("created ");hex(j);text(" last ");hex(hr);text("\r\n");IClassFactory_Release(factory);
 }snapshot(m,"after");text("COMPLETE\r\n");
 done:CloseHandle(output);ExitProcess(0);
}
'''.replace('COUNTS',str(counts))
    arrays='\n'.join('static const BYTE '+name+'[]={'+','.join(map(str,raw))+'};' for name,raw in [('mm_old',old),('mm_new',new)])
    program=program.replace('static void snapshot',arrays+'\n'+(R/'dxt_mm_v62.h').read_text()+'\nstatic void snapshot',1)
    emitted=d.pefile.PE(data=instrumented,fast_load=True);regions=[(code_at,body),*wrappers,*[(s['rva'],emitted.get_data(s['rva'],6)) for s in sites]]
    binding='static int binding(HMODULE m) { BYTE *base=(BYTE*)m;unsigned i;IMAGE_DOS_HEADER *dos=(IMAGE_DOS_HEADER*)m;IMAGE_NT_HEADERS *nt;if(dos->e_magic!=0x5a4d)return 0;nt=(IMAGE_NT_HEADERS*)(base+dos->e_lfanew);if(nt->Signature!=0x4550 || nt->OptionalHeader.SizeOfImage!='+str(emitted.OPTIONAL_HEADER.SizeOfImage)+')return 0;'
    for n,(rva,code) in enumerate(regions):
        assert rva+len(code)<=emitted.OPTIONAL_HEADER.SizeOfImage
        binding+='{static const BYTE code[]={'+','.join(map(str,code))+'};for(i=0;i<sizeof(code);i++)if(base['+str(rva)+'+i]!=code[i])return 0;}'
    binding+='return 1;}\n'
    program=program.replace('static void snapshot',binding+'static void snapshot',1).replace('if(!m)goto done;','if(!m)goto done;if(!binding(m)){text("BINDING_FAILED\\r\\n");goto done;}text("BINDING_PASS\\r\\n");',1)
    c=LAB/'workload.c';c.write_text(program);exe=LAB/'B43PROBE.EXE';compiler=R.parent/'StreetChaves_1.5A/reconstruccion_cpp/herramientas/w64devkit/bin/i686-w64-mingw32-gcc.exe'
    args=[str(compiler),'-march=i386','-mno-sse','-mno-mmx','-O2','-fno-builtin','-fno-stack-protector','-nostdlib','-Wl,--subsystem,windows','-Wl,--entry,_start@0','-o',str(exe),str(c),'-lole32','-luuid','-lkernel32'];q=subprocess.run(args,capture_output=True,text=True,creationflags=0x08000000);assert q.returncode==0,q.stderr
    put('DXTMSFT/windows-frequency/instrumentation.json',dict(source_image=im,source_sha256=sha(source),instrumented_sha256=sha(instrumented),counter_RVA=counts,helper_RVA=code_at,consumers=[dict(index=n,site=s['id'],RVA=s['rva']) for n,s in enumerate(sites)],recognized_counter=55,fallback_counter=56,retired_original_IAT_operand_relocations=retired_relocations,program_sha256=sha(exe.read_bytes()),purpose='Counts only, not timing; extra private stack/counter accesses prevent using this as an integration certificate',CPU_profile='am386-dx40',original_142_candidate_not_modified=True))
    print('Instrumented component workload ready',flush=True)

def prepare():
    vm=LAB/'vm-am386';vm.mkdir(exist_ok=False);source=R/'reports/movzx-v47/windows/486/disk.img';boot=NT4/'vm/arith-v23-v25bool386/boot-cd-classic.img'
    original=locked_copy(source,vm/'disk.img');boot_hash=locked_copy(boot,vm/'boot.img');changes=[];fs=FAT16(vm/'disk.img')
    try:
        for name in ['NTLDR','NTDETECT.COM']:changes.append(install(vm/'boot.img','/'+name,fs.content('/'+name)))
        startup=next(p for p in fs.files if p.endswith('/B43PROBE.EXE'));guest_original=sha(fs.content('/WINNT.1/SYSTEM32/DXTMSFT.DLL'))
    finally:fs.close()
    for path in ['/WINNT.1/SYSTEM32/DXTMSFT.DLL','/WINNT.1/SYSTEM32/DLLCACHE/DXTMSFT.DLL']:changes.append(install(vm/'disk.img',path,(LAB/'DXTMSFT.DLL').read_bytes()))
    changes.append(install(vm/'disk.img',startup,(LAB/'B43PROBE.EXE').read_bytes()))
    ini=b'[boot loader]\r\ntimeout=0\r\ndefault=multi(0)disk(0)rdisk(1)partition(1)\\WINNT.1\r\n[operating systems]\r\nmulti(0)disk(0)rdisk(1)partition(1)\\WINNT.1="DXT v61 frequency lab" /fastdetect /sos\r\n';changes.append(install(vm/'boot.img','/BOOT.INI',ini))
    config=(R/'reports/movzx-v47/windows/486/86box.cfg').read_text();config=config.replace('hdd_01_fn = boot.img','hdd_01_fn = '+(vm/'boot.img').as_posix()).replace('hdd_02_fn = disk.img','hdd_02_fn = '+(vm/'disk.img').as_posix())
    import re
    for k,v in dict(machine='asus386',cpu_family='am386dx',cpu_speed=40000000,cpu_multi=1,fpu_type='387').items():config=re.sub(r'^'+k+r'\s*=.*$',k+' = '+str(v),config,flags=re.M)
    (vm/'86box.cfg').write_text(config);(vm/'nvr').mkdir();shutil.copyfile(NT4/'vm/arith-v23-v25bool386/nvr/asus386.nvr',vm/'nvr/asus386.nvr')
    assert digest(source)==original and digest(boot)==boot_hash
    put('DXTMSFT/windows-frequency/plan.json',dict(source=str(source),source_sha256=original,source_boot=str(boot),source_boot_sha256=boot_hash,guest_DXT_before_sha256=guest_original,changes=changes,ISO_attached=False,strict_source_not_attached=True,config=config))
    print('Fresh frequency clone ready',flush=True)

def run():
    from runtime_harness_v58 import run as private
    private(LAB/'vm-am386','v61-dxt-windows-frequency-am386-r1',420,post_logon_seconds=180)
    fs=FAT16(LAB/'vm-am386/disk.img')
    try:log=fs.content('/DXT61.TXT').decode(errors='replace') if '/DXT61.TXT' in fs.files else None
    finally:fs.close()
    plan=read(LAB/'plan.json');assert digest(Path(plan['source']))==plan['source_sha256']
    put('DXTMSFT/windows-frequency/guest-log.json',dict(log=log,completed=bool(log and 'COMPLETE' in log),frequency_qualified=False,remaining='Bind actual selected CPU, all 57 instrumented counters, source identity and successful class workload; never treat absent output as zero'))
    print('Guest workload complete:',bool(log and 'COMPLETE' in log),flush=True)

def prepare_v58():
    protected=R/'reports/performance-v58/protected-am386-explorer';certificate=read(protected/'MILESTONE-VERIFIED.json');vm=LAB/'vm-protected-v58';vm.mkdir(exist_ok=True)
    assert not any(vm.iterdir()),'Never overwrite an existing completed/partial lab; inspect and record recovery first'
    from compressed_lab_copy_v62 import compressed_copy
    source_hash=compressed_copy(protected/'disk.img',vm/'disk.img');assert source_hash==certificate['disk_SHA256']
    shutil.copyfile(protected/'86box.cfg',vm/'86box.cfg');shutil.copytree(protected/'nvr',vm/'nvr')
    for p in vm.rglob('*'):
        if p.is_file():assert p.resolve().is_relative_to(vm.resolve());p.chmod(0o666)
    config=(vm/'86box.cfg').read_text().replace('hdd_01_fn = disk.img','hdd_01_fn = '+(vm/'disk.img').as_posix());assert '.iso' not in config.lower();(vm/'86box.cfg').write_text(config)
    fs=FAT16(vm/'disk.img')
    try:startup=next(p for p in fs.files if p.endswith('/B43PROBE.EXE'));before=sha(fs.content('/WINNT.1/SYSTEM32/DXTMSFT.DLL'))
    finally:fs.close()
    changes=[install(vm/'disk.img',startup,(LAB/'B43PROBE.EXE').read_bytes())]
    for path in ['/WINNT.1/SYSTEM32/DXTMSFT.DLL','/WINNT.1/SYSTEM32/DLLCACHE/DXTMSFT.DLL']:changes.append(install(vm/'disk.img',path,(LAB/'DXTMSFT.DLL').read_bytes()))
    assert digest(protected/'disk.img')==source_hash
    put('DXTMSFT/windows-frequency/plan-protected-v58.json',dict(source=str(protected/'disk.img'),source_sha256=source_hash,guest_DXT_before_sha256=before,changes=changes,ISO_attached=False,strict_source_not_attached=True,config=config,workload_sha256=sha((LAB/'B43PROBE.EXE').read_bytes()),MM_AB_included=True))
    print('Fresh protected-v58 clone prepared',flush=True)

def run_v58():
    from boot_profiles_v58 import run as private
    case=LAB/'run-protected-v58';case.mkdir(exist_ok=True)
    private(case,LAB/'vm-protected-v58','v62-dxt-windows-protected-am386-r1',1500,1200)
    fs=FAT16(LAB/'vm-protected-v58/disk.img')
    try:log=fs.content('/DXT61.TXT').decode(errors='replace') if '/DXT61.TXT' in fs.files else None
    finally:fs.close()
    plan=read(LAB/'plan-protected-v58.json');assert digest(Path(plan['source']))==plan['source_sha256']
    put('DXTMSFT/windows-frequency/guest-log-protected-v58.json',dict(log=log,completed=bool(log and 'after ' in log and 'COMPLETE' in log),MM_AB_completed=bool(log and 'MM62 COMPLETE' in log),frequency_qualified=False,source_plan=str(LAB/'plan-protected-v58.json'),remaining='Validate counters and all A/B rows; no certification from completion marker alone'))
    print('Protected v58 guest workload:',bool(log),flush=True)

def refresh_probe():
    vm=LAB/'vm-protected-v58';plan=read(LAB/'plan-protected-v58.json');fs=FAT16(vm/'disk.img')
    try:startup=next(p for p in fs.files if p.endswith('/B43PROBE.EXE'))
    finally:fs.close()
    change=install(vm/'disk.img',startup,(LAB/'B43PROBE.EXE').read_bytes());plan.setdefault('probe_revisions',[]).append(dict(previous_sha256=plan['workload_sha256'],change=change));plan['workload_sha256']=sha((LAB/'B43PROBE.EXE').read_bytes());put('DXTMSFT/windows-frequency/plan-protected-v58.json',plan)
    print('Refreshed only stopped disposable clone probe',flush=True)

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('action',choices=['build','prepare','run','prepare_v58','run_v58','refresh_probe']);a=ap.parse_args();globals()[a.action]()
