"""Read the exact IBM VGA object's VRAM, never scan unrelated host heaps."""
import argparse,ctypes as C,ctypes.wintypes as W,gzip,struct,sys,re
from v66_common import *
from prepare_movzx_windows_v47 import NT4
import direct_386_backend as D
sys.path.insert(0,str(NT4));import probe_private_guest_v14 as probe

def main():
    p=argparse.ArgumentParser();p.add_argument('--pid',type=int,required=True);p.add_argument('--tag',required=True);p.add_argument('--close',action='store_true');a=p.parse_args();assert a.tag.replace('-','').isalnum();storage(extra=1<<20)
    exe=NT4/'emulator52/86Box.exe';assert sha(exe)=='3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9';pe=D.pefile.PE(str(exe),fast_load=True)
    checks={0x50b6e3:'41b900000400',0x513626:'4889d3',0x51384f:'8d4e08',0x51389f:'89b388010000',0x5138aa:'488983b0120000',0x513a4d:'48891dd431b308'}
    for at,raw in checks.items():assert pe.get_data(at,len(bytes.fromhex(raw))).hex()==raw
    primary=0x513a54+struct.unpack('<i',pe.get_data(0x513a50,4))[0]
    k=C.WinDLL('kernel32',use_last_error=True);k.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];k.OpenProcess.restype=W.HANDLE;k.CloseHandle.argtypes=[W.HANDLE];k.WaitForSingleObject.argtypes=[W.HANDLE,W.DWORD];h=k.OpenProcess(0x100c10,False,a.pid);assert h
    ps=C.WinDLL('psapi');ps.EnumProcessModules.argtypes=[W.HANDLE,C.c_void_p,W.DWORD,C.POINTER(W.DWORD)];ps.GetModuleFileNameExW.argtypes=[W.HANDLE,W.HMODULE,W.LPWSTR,W.DWORD];mods=(W.HMODULE*1024)();needed=W.DWORD();assert ps.EnumProcessModules(h,mods,C.sizeof(mods),C.byref(needed));base=None
    for module in mods[:needed.value//C.sizeof(W.HMODULE)]:
        path=C.create_unicode_buffer(32768);ps.GetModuleFileNameExW(h,module,path,len(path))
        if Path(path.value).resolve()==exe.resolve():base=int(module)
    assert base is not None
    nt=C.WinDLL('ntdll');nt.NtSuspendProcess.argtypes=[W.HANDLE];nt.NtResumeProcess.argtypes=[W.HANDLE];paused=False
    try:
        assert nt.NtSuspendProcess(h)==0;paused=True;svga=struct.unpack('<Q',probe.read(h,base+primary,8))[0];state=probe.read(h,svga,0x13f0);vram=struct.unpack_from('<Q',state,0x12b0)[0];size=struct.unpack_from('<I',state,0x188)[0];assert size==0x40000 and struct.unpack_from('<Q',state,0xf70)[0]==svga
        regions=list(probe.regions(h));assert any(r.BaseAddress<=vram and vram+size<=r.BaseAddress+r.RegionSize and r.Type==0x20000 and r.Protect==4 for r in regions)
        raw=probe.read(h,vram,size);ram=[r for r in regions if r.Type==0x20000 and r.Protect==4 and 32<<20<=r.RegionSize<=(32<<20)+4096];assert len(ram)==1;bda=probe.read(h,ram[0].BaseAddress,4096)
        cpu=probe.read(h,base+0x419d0c0,416)
    finally:
        if paused:assert nt.NtResumeProcess(h)==0
    columns=struct.unpack_from('<H',bda,0x44a)[0];rows=bda[0x484]+1;mode=bda[0x449];crtc=state[0xf80:0xf80+32];start=(crtc[12]<<8)|crtc[13];lines=[]
    if mode in (3,7) and 1<=columns<=160 and 1<=rows<=100:
        for row in range(rows):
            offset=(start+row*columns)*4;line=bytes(raw[(offset+col*4)&(size-1)] for col in range(columns));lines.append(line.decode('cp437').rstrip())
    folder=O/'boot'/a.tag;folder.mkdir(exist_ok=False);compressed=gzip.compress(raw,mtime=0);assert gzip.decompress(compressed)==raw;(folder/'VGA-VRAM.bin.gz').write_bytes(compressed)
    u=lambda at:struct.unpack_from('<I',cpu,at)[0]
    result=dict(PID=a.pid,exe_sha256=sha(exe),module_base=hex(base),primary_global_RVA=hex(primary),SVGA_pointer=hex(svga),VRAM_pointer=hex(vram),VRAM_bytes=size,VRAM_SHA256=hashlib.sha256(raw).hexdigest(),derivation=dict(IBM_VGA_device_RVA='0x2aa2fe0',init='0x50b650',SVGA_init='0x513530',SVGA_argument='RDX copied to RBX',VRAM_field='RBX+0x12B0 receives calloc(memsize+8,1)',VRAM_size_field='RBX+0x188 receives memsize',primary_store='RIP-relative store at0x513A4D receives same RBX',verified_instruction_bytes={hex(at):raw for at,raw in checks.items()}),BDA=dict(mode=mode,columns=columns,rows=rows,page_offset=struct.unpack_from('<H',bda,0x44e)[0]),CRTC_hex=crtc.hex(),display_start=start,lines=lines,candidate_legacy_CPU=dict(EIP=hex(u(0x44)),CS_base=hex(u(0xfc)),CR0_offset18c=hex(u(0x18c)),registers=[hex(u(at)) for at in range(0,32,4)]),scope='Exact source-derived IBM VGA device storage, decoded as planar text using BDA/CRTC. No full-host heap string scan or host screenshot.')
    save('boot/'+a.tag+'/VGA.json',result);print('\n'.join(lines),flush=True)
    if a.close:
        # Bind the requested PID to the exact still-active run before closing.
        text=(R/'v66-native-COM-r1.log').read_text();assert int(re.search(r'Private invisible 86Box process (\d+)',text)[1])==a.pid
        from native_runtime_v66 import close_owned
        user=C.WinDLL('user32',use_last_error=True);user.GetProcessWindowStation.restype=W.HANDLE;callback_type=C.WINFUNCTYPE(W.BOOL,W.LPWSTR,W.LPARAM);user.EnumDesktopsW.argtypes=[W.HANDLE,callback_type,W.LPARAM];names=[];callback=callback_type(lambda name,param:(names.append(name) or True));assert user.EnumDesktopsW(user.GetProcessWindowStation(),callback,0)
        user.OpenDesktopW.argtypes=[W.LPCWSTR,W.DWORD,W.BOOL,W.DWORD];user.OpenDesktopW.restype=W.HANDLE;user.CloseDesktop.argtypes=[W.HANDLE];win_callback=C.WINFUNCTYPE(W.BOOL,W.HWND,W.LPARAM);user.EnumDesktopWindows.argtypes=[W.HANDLE,win_callback,W.LPARAM];user.GetWindowThreadProcessId.argtypes=[W.HWND,C.POINTER(W.DWORD)]
        receipt=None
        for name in names:
            if not name.startswith('Nt4V14Test'):continue
            desktop=user.OpenDesktopW(name,0,False,0x41)
            if not desktop:continue
            found=[]
            def visit(window,param):
                owner=W.DWORD();user.GetWindowThreadProcessId(window,C.byref(owner))
                if owner.value==a.pid:found.append(int(window))
                return True
            cb=win_callback(visit)
            try:
                user.EnumDesktopWindows(desktop,cb,0)
                if found:receipt=close_owned(desktop,a.pid,h,k);break
            finally:user.CloseDesktop(desktop)
        assert receipt is not None,'Owned hidden desktop not found; no process killed';save('boot/'+a.tag+'/normal-host-close.json',receipt);print(receipt,flush=True)
    k.CloseHandle(h)

if __name__=='__main__':main()
