"""Coherent reads from the handle of an owned private emulator; never guest writes."""
import ctypes as C
from ctypes import wintypes as W
import json,struct,subprocess,sys
from perf_storage_v59 import R,sha
from recover_windows_v57x import NT4
from portable_arithmetic_proofs_v56 import dependency
sys.path.insert(0,str(NT4))
import probe_private_guest_v14 as probe

class Reader:
    def __init__(self):
        self.folder=R/'reports/performance-v63/profiler-r2';self.exe=self.folder/'86Box.exe'
        contract=json.loads((self.folder/'contract.json').read_text());assert sha(self.exe)==contract['exe_SHA256'] and contract['row_bytes']==120
        self.pe=dependency('pefile').PE(str(self.exe),fast_load=True);self.preferred=self.pe.OPTIONAL_HEADER.ImageBase
        nm=R.parent/'86box-ezra-local/deps/ucrt64/bin/nm.exe'
        p=subprocess.run([str(nm),'--defined-only',str(self.exe)],capture_output=True,text=True,check=True,creationflags=0x08000000)
        self.symbols={}
        for line in p.stdout.splitlines():
            x=line.split()
            if len(x)==3:self.symbols.setdefault(x[2],[]).append(int(x[0],16)-self.preferred)
        self.groups=[]
        paths=sorted(self.symbols['p43_path'])
        for index,start in enumerate(paths):
            end=paths[index+1] if index+1<len(paths) else start+0x400000
            g={'p43_path':start}
            for name in ['p43_rows','p43_count','p43_overflow','p43_unreadable','p43_dispatches','nt4_p32_targets','nt4_p32_count']:
                matches=[x for x in self.symbols[name] if start<=x<end];assert len(matches)==1,(name,matches);g[name]=matches[0]
            self.groups.append(g)
        self.nt=C.WinDLL('ntdll');self.nt.NtSuspendProcess.argtypes=[W.HANDLE];self.nt.NtSuspendProcess.restype=C.c_long
        self.nt.NtResumeProcess.argtypes=[W.HANDLE];self.nt.NtResumeProcess.restype=C.c_long
        self.layout=struct.Struct('<7I8s4x7Qi4xQQ');assert self.layout.size==120

    def base(self,handle):
        ps=C.WinDLL('psapi',use_last_error=True);ps.EnumProcessModules.argtypes=[W.HANDLE,C.c_void_p,W.DWORD,C.POINTER(W.DWORD)]
        ps.GetModuleFileNameExW.argtypes=[W.HANDLE,W.HMODULE,W.LPWSTR,W.DWORD]
        mods=(W.HMODULE*1024)();needed=W.DWORD();assert ps.EnumProcessModules(handle,mods,C.sizeof(mods),C.byref(needed))
        for mod in mods[:needed.value//C.sizeof(W.HMODULE)]:
            name=C.create_unicode_buffer(2048);ps.GetModuleFileNameExW(handle,mod,name,2048)
            if __import__('pathlib').Path(name.value).resolve()==self.exe.resolve():return int(mod)
        raise AssertionError('Owned exact emulator module not found')

    def capture(self,handle):
        """Caller must hold NtSuspendProcess for the entire capture."""
        base=self.base(handle);read=lambda at,n:probe.read(handle,at,n)
        def value(name,fmt):
            assert len(self.symbols[name])==1
            return struct.unpack(fmt,read(base+self.symbols[name][0],struct.calcsize(fmt)))[0]
        tick=value('tsc','<Q');ram_pointer=value('ram','<Q')
        ram=b''.join(read(ram_pointer+i,1<<20) for i in range(0,32<<20,1<<20))
        groups=[]
        active=value('nt4_ud43_current','<Q')
        for g in self.groups:
            count=struct.unpack('<I',read(base+g['p43_count'],4))[0];assert count<=8192
            raw=read(base+g['p43_rows'],count*120) if count else b'';rows=[]
            for n in range(count):
                x=self.layout.unpack_from(raw,n*120);assert x[5]<=8 and x[15] in [0,1]
                rows.append(dict(pc=x[0],cr3=x[1],FS_base=x[2],cpl=x[3],kind=x[4],phase=x[6],bytes=x[7][:x[5]].hex(),attempts=x[8],UD=x[9],opcode_debit=x[10],inclusive_returns=x[11],inclusive_return_ticks=x[12],first=x[13],last=x[14],pending=x[15],start=x[16],negative_dispatch_debits=x[17],possible_inflight=active==base+g['p43_rows']+n*120))
            counter=lambda name:struct.unpack('<Q',read(base+g[name],8))[0]
            targets=[];nc=struct.unpack('<I',read(base+g['nt4_p32_count'],4))[0];assert nc<=4096
            traw=read(base+g['nt4_p32_targets'],nc*376) if nc else b''
            for n in range(nc):
                x=struct.unpack_from('<4I64s5Q',traw,n*376)
                targets.append(dict(pc=x[0],cr3_filter=x[1],id=x[2],bytes=x[4][:x[3]].hex(),post_nonfault_dispatches=x[5],byte_matches=x[6],mismatch=x[7],unreadable=x[8],overflow=x[9]))
            groups.append(dict(rows=rows,targets=targets,dispatches=counter('p43_dispatches'),overflow=counter('p43_overflow'),unreadable=counter('p43_unreadable')))
        cpu=value('cpu_s','<Q');family=value('cpu_f','<Q')
        string=lambda address:read(address,128).split(b'\0')[0].decode('ascii')
        actual=dict(family=string(struct.unpack('<Q',read(family+24,8))[0]),CPU_name=string(struct.unpack('<Q',read(cpu,8))[0]),hz=struct.unpack('<I',read(cpu+24,4))[0],multiplier=struct.unpack('<d',read(cpu+32,8))[0],bus_hz=value('cpu_busspeed','<d'))
        assert value('tsc','<Q')==tick
        return ram,dict(model_tsc=tick,groups=groups,actual_CPU=actual,exe_SHA256=sha(self.exe),coherent_owned_process_pause=True,guest_memory_written=False)
