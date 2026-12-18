"""Small passive progress reads; no full RAM capture or guest writes."""
import ctypes as C
from ctypes import wintypes as W
import json
from pathlib import Path
import struct
import sys
import time
from perf_storage_v59 import R,sha
from observer_callers_reader_perf_v64 import Reader
import observer_reader_perf_v63 as host
from portable_arithmetic_proofs_v56 import dependency


def main(pid,run,experiment='io-diagnostic'):
    assert experiment in ['io-diagnostic','persistence-diagnostic-r2','msvcrt-integration','msvcrt-integration-r2','io-persistence-r3','msvcrt-integration-r3','io-persistence-r4','io-persistence-r5','io-persistence-r6','io-persistence-r7','msvcrt-integration-r4','msvcrt-integration-r5','msvcrt-integration-r6','crypto-api',*['cpu-smoke-'+p for p in ['dx2','dx4','am5x86-133','am5x86-160']]]
    assert 1<=run<=9;folder=R/f'reports/performance-v66/{experiment}/run{run:02d}'
    owner=json.loads((folder/'owner.json').read_text());assert owner['pid']==pid
    plan=json.loads((folder/'plan.json').read_text());reader=Reader();assert sha(reader.exe)==plan['emulator_SHA256']
    build=json.loads((folder.parent/'build.json').read_text())
    k=C.WinDLL('kernel32',use_last_error=True);k.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];k.OpenProcess.restype=W.HANDLE;k.CloseHandle.argtypes=[W.HANDLE]
    handle=k.OpenProcess(0x410,False,pid);assert handle,C.get_last_error()
    result=dict(pid=pid,run=run,observation_unix=time.time(),guest_written=False,guest_suspended=False,full_RAM_capture=False)
    try:
        base=reader.base(handle);pointer=struct.unpack('<Q',host.probe.read(handle,base+reader.symbols['ram'][0],8))[0]
        result['model_tsc']=struct.unpack('<Q',host.probe.read(handle,base+reader.symbols['tsc'][0],8))[0]
        active_cr3=struct.unpack('<I',host.probe.read(handle,base+reader.symbols['cr3'][0],4))[0]&0xfffff000
        result['active_guest_CR3']=active_cr3
        prefix=host.probe.read(handle,base+reader.symbols['cpu_state'][0],96)
        result['CPU_prefix_diagnostic']=dict(pc=struct.unpack_from('<I',prefix,68)[0],oldpc=struct.unpack_from('<I',prefix,72)[0],
            registers=list(struct.unpack_from('<8I',prefix)),abrt=prefix[90],
            layout_scope='Offsets before any conditional FPU layout, derived from local64-bit cpu_state_t prefix; diagnostic only')
        state_base=base+reader.symbols['cpu_state'][0]
        segment=host.probe.read(handle,state_base+0x104,12)
        cs_base=struct.unpack_from('<I',segment)[0];selector=struct.unpack_from('<H',segment,10)[0]
        cr0=struct.unpack('<I',host.probe.read(handle,state_base+0x194,4))[0]
        result['CPU_segment_diagnostic']=dict(CS_base=cs_base,CS_selector=selector,CR0=cr0,paging_enabled=bool(cr0&0x80000000),
            linear_PC=(cs_base+result['CPU_prefix_diagnostic']['pc'])&0xffffffff,
            binding='Exact loadcs and loadcscall functions: selector store10E,real-mode base=selector<<4 store104,CR0PE test194')
        def physical(at,n):
            assert 0<=at and at+n<=build.get('guest_RAM_bytes',32<<20)
            return host.probe.read(handle,pointer+at,n)
        def dword(at):return struct.unpack('<I',physical(at,4))[0]
        def virtual(va,n,cr3=active_cr3):
            output=bytearray()
            while n:
                pd=dword(cr3+(va>>22)*4)
                if not pd&1:raise ValueError('PDE not present')
                if pd&128:at=(pd&0xffc00000)+(va&0x3fffff)
                else:
                    pt=dword((pd&0xfffff000)+((va>>12)&1023)*4)
                    if not pt&1:raise ValueError('PTE not present')
                    at=(pt&0xfffff000)+(va&4095)
                amount=min(n,4096-(va&4095));output.extend(physical(at,amount));va+=amount;n-=amount
            return bytes(output)
        def vword(va,cr3=active_cr3):return struct.unpack('<I',virtual(va,4,cr3))[0]
        if not cr0&0x80000000:
            linear=result['CPU_segment_diagnostic']['linear_PC']
            if 0<=linear<build.get('guest_RAM_bytes',32<<20)-32:result['physical_boot_PC_bytes']=physical(linear,32).hex()
            raise ValueError('Paging disabled: stale kernel structures are not an active Windows observation')
        source=dependency('pefile').PE(str(R/'reports/performance-v62/active/ntoskrnl.exe'))
        exports={x.name.decode():x.address for x in source.DIRECTORY_ENTRY_EXPORT.symbols if x.name}
        kernelbase=0x80400000;assert virtual(kernelbase,2)==b'MZ'
        result['kernel_tick_count']=list(struct.unpack('<3I',virtual(kernelbase+exports['KeTickCount'],12)))
        try:
            head=kernelbase+0x815c0;entry=vword(head);previous=head;seen_modules=set();modules=[]
            while entry!=head:
                assert entry not in seen_modules and len(seen_modules)<256 and vword(entry+4)==previous
                seen_modules.add(entry);length,maximum,name_pointer=struct.unpack('<HHI',virtual(entry+0x2c,8))
                assert 0<length<=maximum<=1024 and not length%2
                modules.append(dict(name=virtual(name_pointer,length).decode('utf-16le'),base=vword(entry+0x18),size=vword(entry+0x20)))
                previous=entry;entry=vword(entry)
            assert vword(head+4)==previous
            pc=result['CPU_segment_diagnostic']['linear_PC'];result['current_PC_module']=next((m for m in modules if m['base']<=pc<m['base']+m['size']),None)
            result['loaded_modules_diagnostic']=modules
            result['current_PC_bytes']=virtual(pc,32).hex()
            esp=result['CPU_prefix_diagnostic']['registers'][4]
            stack_size=min(1024,0x4000-(esp&0x3fff))//4*4
            stack=list(struct.unpack('<'+'I'*(stack_size//4),virtual(esp,stack_size)))
            result['stack_diagnostic']={'ESP':esp,'words':stack,'module_address_hints':[
                dict(offset=4*i,value=value,module=m['name'],RVA=value-m['base'])
                for i,value in enumerate(stack) for m in modules if m['base']<=value<m['base']+m['size']],
                'scope':'Unwound raw stack hints only; not a certified call stack'}
        except (ValueError,AssertionError) as error:result['module_context_incomplete']=repr(error)
        bugcheck=list(struct.unpack('<5I',virtual(kernelbase+exports['KiBugCheckData'],20)))
        ep=vword(kernelbase+exports['PsInitialSystemProcess']);seen=set();processes=[]
        try:
            head=ep+0x50;entry=vword(head);seen_threads=set();threads=[]
            while entry!=head:
                assert entry not in seen_threads and len(seen_threads)<48;seen_threads.add(entry)
                thread=entry-0x1a4
                assert virtual(thread,1)==b'\x06' and vword(thread+0x44)==ep and vword(vword(entry)+4)==entry
                top=vword(thread+0x18);sp=vword(thread+0x28)
                row=dict(thread=thread,state_byte=virtual(thread+0x2d,1)[0],stack_top=top,kernel_stack=sp)
                if 0<top-sp<=0x10000:
                    length=min((top-sp)//4*4,2048)
                    words=struct.unpack('<'+'I'*(length//4),virtual(sp,length))
                    row['module_address_hints']=[dict(offset=4*i,value=value,module=m['name'],RVA=value-m['base'])
                        for i,value in enumerate(words) for m in modules if m['base']<=value<m['base']+m['size']]
                    tail=struct.unpack('<1024I',virtual(top-4096,4096))
                    row['stack_tail_module_hints']=[dict(VA=top-4096+4*i,value=value,module=m['name'],RVA=value-m['base'])
                        for i,value in enumerate(tail) for m in modules if m['base']<=value<m['base']+m['size']]
                threads.append(row);entry=vword(entry)
            result['System_threads_structural_diagnostic']=threads
        except (AssertionError,ValueError) as error:result['thread_observation_incomplete']=repr(error)
        while ep and ep not in seen and len(seen)<100:
            if virtual(ep,1)!=b'\x03':break
            seen.add(ep);name=virtual(ep+0x1fc,16).split(b'\0')[0].decode(errors='replace');process_pid=vword(ep+0x9c)
            processes.append(dict(name=name,pid=process_pid))
            if name.lower() in build.get('owned_process_names',['b43probe.exe']):
                cr3=vword(ep+0x18)
                values=list(struct.unpack('<16I',virtual(build['phase_VA'],64,cr3)))
                assert values[0]==0x66a0d00d and values[2]==process_pid
                assert virtual(values[4]+0x20,8,cr3)==struct.pack('<2I',values[2],values[3])
                assert vword(ep+0x9c)==process_pid and vword(ep+0x18)==cr3
                result['owned_workload_phase']=values
                raw=virtual(build['rows_VA'],min(values[8],48)*128,cr3)
                result['completed_rows']=[dict(zip(build['fields'],struct.unpack_from('<32I',raw,128*i))) for i in range(min(values[8],48))]
            ep=vword(ep+0xa0)-0xa0
        result.update(bugcheck=bugcheck,processes=processes,kernel_present=True)
    except Exception as error:result['observation_incomplete']=repr(error)
    finally:k.CloseHandle(handle)
    with (folder/'passive-progress.jsonl').open('a') as stream:stream.write(json.dumps(result)+'\n')
    print(json.dumps({k:v for k,v in result.items() if k not in ['completed_rows','processes']},indent=2))


if __name__=='__main__':main(int(sys.argv[1]),int(sys.argv[2]),sys.argv[3] if len(sys.argv)>3 else 'io-diagnostic')
