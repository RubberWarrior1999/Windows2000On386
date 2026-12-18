"""Observe HALT independently of the inherited volume-dirty marker.

Kernel shutdown and a clean filesystem marker are distinct gates. Neither
native Event6006 alone nor a persistent dirty bit proves CPU shutdown state.
"""
import ctypes as C
import json,struct,time
from pathlib import Path
from perf_storage_v59 import sha
from reset_private_slot_v66 import SLOT
from inspect_windows_events_v66 import parse
from recover_windows_v57x import FAT16
import observer_reader_perf_v63 as host
from storage_budget_v66 import sample
import wait_native_shutdown_v66 as prior
from bind_cpu_segment_layout_v66 import bind


def cpu_halt(handle,reader,base,layout):
    assert reader.nt.NtSuspendProcess(handle)==0
    try:
        read=lambda at,n:host.probe.read(handle,at,n)
        ram=struct.unpack('<Q',read(base+reader.symbols['ram'][0],8))[0]
        cr3=struct.unpack('<I',read(base+reader.symbols['cr3'][0],4))[0]&0xfffff000
        state=base+reader.symbols['cpu_state'][0]
        pc=struct.unpack('<I',read(state+68,4))[0]
        cs_base=struct.unpack('<I',read(state+0x104,4))[0];selector=struct.unpack('<H',read(state+0x10e,2))[0]
        cr0=struct.unpack('<I',read(state+0x194,4))[0];pc=(pc+cs_base)&0xffffffff
        if not cr0&0x80000000:
            return dict(CPU_PC=pc,CS_base=cs_base,CS_selector=selector,CR0=cr0,paging_enabled=False,
                firmware_mode=not bool(cr0&1) and 0xf0000<=pc<0x100000,
                physical_code=read(ram+pc,16).hex() if pc<(32<<20)-16 else None,halt_instruction=False)
        d=lambda at:struct.unpack('<I',read(ram+at,4))[0]
        pd=d(cr3+(pc>>22)*4);assert pd&1
        if pd&128:physical=(pd&0xffc00000)+(pc&0x3fffff)
        else:
            pt=d((pd&0xfffff000)+((pc>>12)&1023)*4);assert pt&1
            physical=(pt&0xfffff000)+(pc&4095)
        flags=read(base+reader.symbols['cpu_state'][0]+layout['IF_high_byte_offset'],1)[0]
        halted=struct.unpack('<I',read(base+reader.symbols['cpu_events'][0]+layout['HALT_event_offset'],4))[0]
        opcode=read(ram+physical,1).hex()
        return dict(CPU_PC=pc,CS_base=cs_base,CS_selector=selector,CR0=cr0,paging_enabled=True,opcode=opcode,IF_enabled=bool(flags&2),cpu_halted=halted,
                    halt_instruction=pc>=0x80000000 and opcode=='f4' and not flags&2 and halted==1)
    finally:assert reader.nt.NtResumeProcess(handle)==0


def wait_native_shutdown(handle,reader,case,k,timeout=900):
    base=reader.base(handle);started=time.monotonic();observations=[];layout=prior.halt_layout(reader,case);bind(reader,case)
    import bind_cpu_segment_layout_v66 as segment_source
    for source in [Path(__file__),Path(prior.__file__),Path(segment_source.__file__)]:
        target=case/('shutdown-dependency-'+sha(source)+'.py')
        if not target.exists():target.write_bytes(source.read_bytes())
    while time.monotonic()-started<timeout:
        row=dict(elapsed_host_seconds=time.monotonic()-started)
        with (SLOT/'disk.img').open('rb') as f:
            m=f.read(512);volume=struct.unpack_from('<I',m,454)[0]*512;f.seek(volume);boot=f.read(512)
            f.seek(volume+struct.unpack_from('<H',boot,14)[0]*512+2);flag=struct.unpack('<H',f.read(2))[0]
        row.update(FAT_entry1=flag,boot_sector_byte25=boot[0x25],
                   filesystem_clean_mark=bool(flag&0x8000) and not bool(boot[0x25]&1))
        try:
            fs=FAT16(SLOT/'disk.img')
            try:events=parse(fs.content('/WINNT.1/SYSTEM32/CONFIG/SYSEVENT.EVT'))
            finally:fs.close()
            stops=[x['number'] for x in events['records'] if x['event_ID']==6006 and x['source']=='EventLog']
            boots=[x['number'] for x in events['records'] if x['event_ID']==6005 and x['source']=='EventLog']
            row.update(latest6006=max(stops,default=0),latest6005=max(boots,default=0),all_active_events_parsed=events['all_active_records_found'])
        except (AssertionError,OSError,ValueError,struct.error,KeyError) as error:row['event_observation_incomplete']=repr(error)
        exited=k.WaitForSingleObject(handle,0)==0;row['emulator_exited']=exited
        if not exited:
            try:row.update(cpu_halt(handle,reader,base,layout))
            except (AssertionError,OSError,ValueError,struct.error) as error:row['CPU_observation_incomplete']=repr(error)
        native=(row.get('latest6006',0)>row.get('latest6005',0)>0 and row.get('all_active_events_parsed')
                and (exited or row.get('halt_instruction')))
        observations.append(row)
        if native:
            clean=row['filesystem_clean_mark']
            result=dict(observed=clean,kernel_shutdown_observed=True,filesystem_clean_mark=clean,evidence=observations,
                status='NATIVE_HALT_AND_CLEAN_FILESYSTEM_MARK' if clean else 'NATIVE_HALT_OBSERVED_PERSISTENT_DIRTY_MARK_OPEN',
                source='Native6006 after6005 and CPU HALT (or native exit); filesystem flags checked separately',guest_memory_written=False)
            (case/'native-clean-shutdown.json').write_text(json.dumps(result,indent=2));return result
        sample('waiting for native shutdown, independent of dirty marker');time.sleep(5)
    result=dict(observed=False,kernel_shutdown_observed=False,evidence=observations,
                reason='Native shutdown evidence incomplete within bounded host wait',guest_memory_written=False)
    (case/'native-clean-shutdown.json').write_text(json.dumps(result,indent=2));return result
