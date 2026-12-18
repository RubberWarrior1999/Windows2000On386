"""Bounded passive boot watcher; no guest writes, resets or VM suspension."""
import ctypes as C
from ctypes import wintypes as W
import json,struct,sys,time
from pathlib import Path
from perf_storage_v59 import R,sha
from observer_callers_reader_perf_v64 import Reader
import observer_reader_perf_v63 as host
from portable_arithmetic_proofs_v56 import dependency
from bind_cpu_segment_layout_v66 import bind


def main(pid,seconds):
    assert 1<=seconds<=120;case=R/'reports/performance-v66/io-persistence-r7/run02'
    assert json.loads((case/'owner.json').read_text())['pid']==pid
    reader=Reader();assert sha(reader.exe)==json.loads((case/'plan.json').read_text())['emulator_SHA256'];bind(reader,case)
    k=C.WinDLL('kernel32',use_last_error=True);k.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];k.OpenProcess.restype=W.HANDLE;k.CloseHandle.argtypes=[W.HANDLE]
    handle=k.OpenProcess(0x410,False,pid);assert handle,C.get_last_error()
    source=dependency('pefile').PE(str(R/'reports/performance-v62/active/ntoskrnl.exe'))
    ex={e.name.decode():e.address for e in source.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    source.relocate_image(0x80400000);anchor=source.get_data(ex['KeBugCheckEx'],16)
    rows=[];began=time.monotonic();next_row=0
    try:
        base=reader.base(handle)
        read=lambda at,n:host.probe.read(handle,at,n)
        ram=struct.unpack('<Q',read(base+reader.symbols['ram'][0],8))[0];state=base+reader.symbols['cpu_state'][0]
        def physical(at,n):
            assert 0<=at and at+n<=32<<20;return read(ram+at,n)
        def d(at):return struct.unpack('<I',physical(at,4))[0]
        def virtual(va,n,cr3):
            pd=d(cr3+(va>>22)*4);assert pd&1
            if pd&128:at=(pd&0xffc00000)+(va&0x3fffff)
            else:
                pt=d((pd&0xfffff000)+((va>>12)&1023)*4);assert pt&1;at=(pt&0xfffff000)+(va&4095)
            assert (va&4095)+n<=4096;return physical(at,n)
        while time.monotonic()-began<seconds:
            row=dict(unix=time.time(),elapsed=time.monotonic()-began)
            try:
                cr0=struct.unpack('<I',read(state+0x194,4))[0];pc=struct.unpack('<I',read(state+68,4))[0]
                cs=struct.unpack('<I',read(state+0x104,4))[0];row.update(CR0=cr0,linear_PC=(cs+pc)&0xffffffff)
                row['model_tsc']=struct.unpack('<Q',read(base+reader.symbols['tsc'][0],8))[0]
                if cr0&0x80000000:
                    cr3=struct.unpack('<I',read(base+reader.symbols['cr3'][0],4))[0]&0xfffff000
                    assert virtual(0x80400000+ex['KeBugCheckEx'],16,cr3)==anchor
                    row['bugcheck']=list(struct.unpack('<5I',virtual(0x80400000+ex['KiBugCheckData'],20,cr3)))
                    row['kernel_ticks']=list(struct.unpack('<3I',virtual(0x80400000+ex['KeTickCount'],12,cr3)))
            except (AssertionError,OSError,ValueError,struct.error) as error:row['unqualified_transition']=repr(error)
            now=time.monotonic()-began
            if now>=next_row or any(row.get('bugcheck',[])):
                rows.append(row);next_row=now+1
                if any(row.get('bugcheck',[])):print('SOURCE_BOUND_BUGCHECK',row,flush=True)
            time.sleep(.1)
    finally:k.CloseHandle(handle)
    result=dict(pid=pid,seconds=time.monotonic()-began,guest_written=False,guest_suspended=False,full_RAM_captured=False,
                emulator_SHA256=sha(reader.exe),kernel_source_SHA256=sha(R/'reports/performance-v62/active/ntoskrnl.exe'),rows=rows,
                scope='Only qualified paged kernel anchor admits bugcheck/tick reads; absence during this bounded watch is inconclusive')
    out=case/('boot-watch-'+str(int(time.time()))+'.json');out.write_text(json.dumps(result,indent=2));print('BOOT_WATCH_COMPLETE',str(out),len(rows),flush=True)


if __name__=='__main__':main(int(sys.argv[1]),int(sys.argv[2]))
