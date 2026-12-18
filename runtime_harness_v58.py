"""Versioned extension of the private harness, without editing v57 scripts."""
import inspect,types
import recover_windows_v57x as previous

def run(vm,label,seconds,post_logon_seconds=180):
    code=inspect.getsource(previous.run)
    # A heuristic scan can match Qt/environment strings, not guest VRAM.
    # Disable it until the exact device-owned pointer is source-bound.
    code=code.replace('probe=private.probe;messages=[];read_bytes=0','return []\n        probe=private.probe;messages=[];read_bytes=0')
    # Include enough bytes to decode the caller of a real-mode BIOS wait.
    code=code.replace("BIOS_ticks=struct.unpack_from('<I',guest_ram,0x46c)[0],","BIOS_ticks=struct.unpack_from('<I',guest_ram,0x46c)[0],low_stack=guest_ram[max(0,u(0x10)-32):u(0x10)+96].hex(),")
    def exact_snapshot_source(function):
        source=inspect.getsource(function)
        needle="        (out/'guest-ram.bin').write_bytes(data);result=summarize(data)"
        assert source.count(needle)==1
        replacement="""        # Freeze only the exact child created above for a coherent final snapshot.
        nt=C.WinDLL('ntdll');nt.NtSuspendProcess.argtypes=[W.HANDLE];nt.NtSuspendProcess.restype=C.c_long
        assert nt.NtSuspendProcess(info.hProcess)==0,'Cannot obtain a stopped child snapshot'
        data=b''.join(probe.read(info.hProcess,base+i,min(1<<20,size-i)) for i in range(0,size,1<<20))
        (out/'guest-ram.bin').write_bytes(data);result=summarize(data)"""
        return source.replace(needle,replacement).replace('stopped_snapshot=False','stopped_snapshot=True')
    namespace=dict(previous.__dict__);namespace['VM']=vm;namespace['inspect']=types.SimpleNamespace(getsource=exact_snapshot_source)
    exec(compile(code,'private-runtime-v58','exec'),namespace)
    namespace['run'](label,seconds,post_logon_seconds)
