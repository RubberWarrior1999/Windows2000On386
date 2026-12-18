"""Private desktop, disposable disk only, no guest input, exact-child lifecycle."""
import ctypes as C,ctypes.wintypes as W,subprocess,json,time,datetime,struct,sys,hashlib
from pathlib import Path
import direct_386_backend as d
from run_strength_microbench_v42 import SI,PI,p
from prepare_resumed_v18 import FAT16
R=d.R;O=R/'reports/reuse-v43/windows-boot'

def verify_kernel(ram):
    manifest=json.loads((R/'installer-v41/ntoskrnl.exe.manifest.json').read_text());raw=(R/'installer-v41/ntoskrnl.exe').read_bytes();pe=d.pefile.PE(data=raw)
    def translate(root,va):
        off=root+((va>>22)&1023)*4
        if off+4>len(ram):return None
        pde=struct.unpack_from('<I',ram,off)[0]
        if not pde&1:return None
        if pde&0x80:return (pde&0xffc00000)|(va&0x3fffff)
        off=(pde&0xfffff000)+((va>>12)&1023)*4
        if off+4>len(ram):return None
        pte=struct.unpack_from('<I',ram,off)[0]
        return (pte&0xfffff000)|(va&4095) if pte&1 else None
    headers=[]
    for page in range(0,len(ram),4096):
        if page+0xc04>len(ram):continue
        entry=struct.unpack_from('<I',ram,page+0xc00)[0]
        if not entry&1 or entry&0xfffff000!=page:continue
        for base in (0x80400000,0x80000000,pe.OPTIONAL_HEADER.ImageBase):
            at=translate(page,base)
            if at is None or ram[at:at+2]!=b'MZ':continue
            try:header=d.pefile.PE(data=ram[at:at+4096],fast_load=True)
            except d.pefile.PEFormatError:continue
            if header.FILE_HEADER.TimeDateStamp!=pe.FILE_HEADER.TimeDateStamp or header.OPTIONAL_HEADER.CheckSum!=pe.OPTIONAL_HEADER.CheckSum:continue
            matches=[]
            for rva in (manifest['shim_rva'],manifest['cow_wrapper_rva'],manifest['direct_privileged_backend']['helper_rva']):
                physical=translate(page,base+rva);expected=pe.get_data(rva,32)
                matches.append(dict(rva=rva,present=physical is not None,matches=physical is not None and ram[physical:physical+32]==expected))
            headers.append(dict(page_directory=page,kernel_base=base,checksum=header.OPTIONAL_HEADER.CheckSum,immutable_code_anchors=matches))
    return dict(status='MATCH' if any(all(x['matches'] for x in h['immutable_code_anchors']) for h in headers) else 'NOT_VERIFIED',candidates=headers,
        limitation='Live RAM is not an atomic snapshot; presence of selected code pages is not a whole-module resident-size measurement')

def main():
    plan=json.loads((O/'plan.json').read_text());assert not (O/'result.json').exists();exe=Path(plan['exe']);assert d.sha(exe.read_bytes())==plan['exe_sha256']
    assert Path(plan['disk']).resolve().is_relative_to((O/'vm').resolve()) and Path(plan['disk']).resolve()!=Path(plan['source_disk']).resolve()
    k=p.k;u=C.WinDLL('user32',use_last_error=True)
    u.CreateDesktopW.argtypes=[W.LPCWSTR,W.LPCWSTR,C.c_void_p,W.DWORD,W.DWORD,C.c_void_p];u.CreateDesktopW.restype=W.HANDLE
    u.CloseDesktop.argtypes=[W.HANDLE];u.CloseDesktop.restype=W.BOOL
    k.CreateProcessW.argtypes=[W.LPCWSTR,W.LPWSTR,C.c_void_p,C.c_void_p,W.BOOL,W.DWORD,C.c_void_p,W.LPCWSTR,C.POINTER(SI),C.POINTER(PI)];k.CreateProcessW.restype=W.BOOL
    k.WaitForSingleObject.argtypes=[W.HANDLE,W.DWORD];k.WaitForSingleObject.restype=W.DWORD
    k.TerminateProcess.argtypes=[W.HANDLE,W.UINT];k.TerminateProcess.restype=W.BOOL
    name='CodexWindows43-'+datetime.datetime.now().strftime('%Y%m%d%H%M%S');desktop=u.CreateDesktopW(name,None,None,0,0x1ff,None)
    if not desktop:raise C.WinError(C.get_last_error())
    child=PI();si=SI();si.cb=C.sizeof(si);si.lpDesktop=name;si.dwFlags=1;si.wShowWindow=0
    args=[str(exe),'-P',plan['vm'],'-R',plan['roms'],'-O',str(O/'global.cfg'),'-L',str(O/'86box.log'),'-N','-W','-V','Private Windows v43 validation']
    result=dict(status='TIMEOUT',production_VM_opened=False,visible_windows=False,private_desktop=name,args=args,guest_input_sent=False,utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
    ram=None;module=None;samples=[];last='';start=time.monotonic();next_report=0
    try:
        if not k.CreateProcessW(str(exe),C.create_unicode_buffer(subprocess.list2cmdline(args)),None,None,False,0,None,str(exe.parent),C.byref(si),C.byref(child)):raise C.WinError(C.get_last_error())
        result['pid']=child.dwProcessId;print('Created disposable hidden Windows child',child.dwProcessId,flush=True);q=d.pefile.PE(str(exe),fast_load=True)
        while time.monotonic()-start<900:
            if k.WaitForSingleObject(child.hProcess,0)==0:result['status']='CHILD_EXITED';break
            if ram is None or module is None:
                regions=list(p.regions(child.hProcess));candidates=[r.BaseAddress for r in regions if r.Type==0x20000 and r.Protect==4 and 32<<20<=r.RegionSize<=(32<<20)+4096]
                if len(candidates)==1:ram=candidates[0]
                for base in {r.AllocationBase for r in regions if r.Type==0x1000000}:
                    try:header=d.pefile.PE(data=p.read(child.hProcess,base,4096),fast_load=True)
                    except (OSError,d.pefile.PEFormatError):continue
                    if (header.FILE_HEADER.TimeDateStamp,header.OPTIONAL_HEADER.SizeOfImage)==(q.FILE_HEADER.TimeDateStamp,q.OPTIONAL_HEADER.SizeOfImage):module=base
            if module:
                state=p.read(child.hProcess,module+0x419d0c0,416);pc,oldpc=struct.unpack_from('<II',state,0x44);csbase=struct.unpack_from('<I',state,0xfc)[0];samples.append(dict(host_seconds=round(time.monotonic()-start,3),pc=pc,oldpc=oldpc,csbase=csbase))
            fs=FAT16(Path(plan['disk']))
            try:marker=fs.content('/B43BOOT.TXT').decode('ascii',errors='replace') if '/B43BOOT.TXT' in fs.files else ''
            finally:fs.close()
            if marker!=last:
                (O/'guest-probe.txt').write_text(marker);print('Guest marker:',marker.splitlines()[-1] if marker else 'empty',flush=True);last=marker
            if 'END WINDOWS PROBE' in marker:
                result['status']='WINDOWS_PROBE_COMPLETED';result['guest_probe']=marker;break
            if 'FAIL ' in marker:result['status']='GUEST_PROBE_FAILED';result['guest_probe']=marker;break
            if time.monotonic()-start>=next_report:
                print('Windows validation',round(time.monotonic()-start),'s','PC',hex(pc+csbase) if module else '?',flush=True);next_report+=30
            time.sleep(.5)
        if ram:
            capture=p.read(child.hProcess,ram,32<<20);(O/'ram.bin').write_bytes(capture);result['resident_kernel']=verify_kernel(capture)
        if module:(O/'cpu-final.bin').write_bytes(p.read(child.hProcess,module+0x419d0c0,416))
    finally:
        if child.hProcess:
            if k.WaitForSingleObject(child.hProcess,0)!=0:k.TerminateProcess(child.hProcess,0);k.WaitForSingleObject(child.hProcess,10000)
            k.CloseHandle(child.hThread);k.CloseHandle(child.hProcess)
        u.CloseDesktop(desktop)
    with Path(plan['source_disk']).open('rb') as source:source_unchanged=hashlib.file_digest(source,'sha256').hexdigest()==plan['source_disk_sha256']
    result.update(elapsed_seconds=time.monotonic()-start,pc_samples=samples,source_disk_unchanged=source_unchanged,
        lifecycle='Only the exact disposable child created by this runner was stopped; the source VM was never opened')
    (O/'result.json').write_text(json.dumps(result,indent=2)+'\n');print(result['status'],result.get('resident_kernel',{}).get('status'),flush=True)

if __name__=='__main__':main()
