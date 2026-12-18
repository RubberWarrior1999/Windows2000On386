"""Observe native event ordering, clean FAT and HALT, with tiny read-only samples."""
import ctypes as C
import json,struct,time
from pathlib import Path
from perf_storage_v59 import sha
from reset_private_slot_v66 import SLOT
from inspect_windows_events_v66 import parse
from recover_windows_v57x import FAT16
import observer_reader_perf_v63 as host
from storage_budget_v66 import sample
from portable_arithmetic_proofs_v56 import dependency


def halt_layout(reader,case):
    """Bind the two adjacent VM/IF tests and HALT store in this exact binary."""
    cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64);md.detail=True;rows=[]
    for at in reader.symbols['opHLT']:
        instructions=list(md.disasm(reader.pe.get_data(at,512),reader.preferred+at));state_regs=set();event_regs=set();tests=set();halt_offsets=set();pc_offsets=set();pc_decrements=[]
        for i in instructions:
            ops=i.operands
            if i.mnemonic=='mov' and len(ops)==2 and ops[0].type==cs.x86.X86_OP_REG:
                state_regs.discard(ops[0].reg);event_regs.discard(ops[0].reg)
            if i.mnemonic=='mov' and len(ops)==2 and ops[0].type==cs.x86.X86_OP_REG and ops[1].type==cs.x86.X86_OP_MEM and ops[1].mem.base==cs.x86.X86_REG_RIP:
                address=i.address+i.size+ops[1].mem.disp-reader.preferred
                value=reader.pe.get_qword_at_rva(address)
                if value==reader.preferred+reader.symbols['cpu_state'][0]:state_regs.add(ops[0].reg)
                if value==reader.preferred+reader.symbols['cpu_events'][0]:event_regs.add(ops[0].reg)
            if len(ops)==2 and ops[0].type==cs.x86.X86_OP_MEM and ops[1].type==cs.x86.X86_OP_IMM:
                if i.mnemonic=='test' and ops[0].mem.base in state_regs and ops[1].imm==2:tests.add(ops[0].mem.disp)
                if i.mnemonic=='sub' and ops[0].mem.base in state_regs and ops[1].imm==1:
                    pc_offsets.add(ops[0].mem.disp)
                    if ops[0].mem.disp==68:pc_decrements.append(i.address)
                if i.mnemonic=='mov' and ops[0].mem.base in event_regs and ops[1].imm==1 and any(0<i.address-pc<32 for pc in pc_decrements):halt_offsets.add(ops[0].mem.disp)
        assert len(tests)==2 and max(tests)==min(tests)+1 and pc_offsets=={68} and len(halt_offsets)==1,(hex(at),tests,pc_offsets,halt_offsets,state_regs,event_regs)
        rows.append(dict(function_RVA=at,IF_high_byte_offset=min(tests),VM_low_byte_offset=max(tests),PC_offset=68,HALT_event_offset=next(iter(halt_offsets))))
    assert rows and len({(x['IF_high_byte_offset'],x['HALT_event_offset']) for x in rows})==1
    result=dict(exe_SHA256=sha(reader.exe),derivation=rows,rule='opHLT tests VM and IF in adjacent state bytes; IF is flags high byte, then eflags VM low byte; PC decrement and halted=1 store cross-checked')
    (case/'native-halt-binary-layout.json').write_text(json.dumps(result,indent=2));return rows[0]


def wait_native_shutdown(handle,reader,case,k,timeout=300):
    base=reader.base(handle);started=time.monotonic();observations=[];layout=halt_layout(reader,case)
    source=Path(__file__);receipt=case/('shutdown-observer-'+sha(source)+'.py')
    if not receipt.exists():receipt.write_bytes(source.read_bytes())
    while time.monotonic()-started<timeout:
        with (SLOT/'disk.img').open('rb') as f:
            m=f.read(512);volume=struct.unpack_from('<I',m,454)[0]*512;f.seek(volume);boot=f.read(512)
            f.seek(volume+struct.unpack_from('<H',boot,14)[0]*512+2);flag=struct.unpack('<H',f.read(2))[0]
        row=dict(elapsed_host_seconds=time.monotonic()-started,FAT_entry1=flag)
        if flag&0x8000:
            fs=FAT16(SLOT/'disk.img')
            try:events=parse(fs.content('/WINNT.1/SYSTEM32/CONFIG/SYSEVENT.EVT'))
            finally:fs.close()
            stops=[x['number'] for x in events['records'] if x['event_ID']==6006 and x['source']=='EventLog'];boots=[x['number'] for x in events['records'] if x['event_ID']==6005 and x['source']=='EventLog']
            row.update(latest6006=max(stops,default=0),latest6005=max(boots,default=0),all_active_events_parsed=events['all_active_records_found'])
            exited=k.WaitForSingleObject(handle,0)==0;row['emulator_exited']=exited
            if not exited:
                assert reader.nt.NtSuspendProcess(handle)==0
                try:
                    read=lambda at,n:host.probe.read(handle,at,n)
                    ram=struct.unpack('<Q',read(base+reader.symbols['ram'][0],8))[0];cr3=struct.unpack('<I',read(base+reader.symbols['cr3'][0],4))[0]&0xfffff000
                    pc=struct.unpack('<I',read(base+reader.symbols['cpu_state'][0]+68,4))[0]
                    def physical32(at):return struct.unpack('<I',read(ram+at,4))[0]
                    pd=physical32(cr3+(pc>>22)*4)
                    if pd&128:physical=(pd&0xffc00000)+(pc&0x3fffff)
                    else:
                        pt=physical32((pd&0xfffff000)+((pc>>12)&1023)*4);assert pd&1 and pt&1;physical=(pt&0xfffff000)+(pc&4095)
                    flags=read(base+reader.symbols['cpu_state'][0]+layout['IF_high_byte_offset'],1)[0]
                    halted=struct.unpack('<I',read(base+reader.symbols['cpu_events'][0]+layout['HALT_event_offset'],4))[0]
                    row.update(CPU_PC=pc,opcode=read(ram+physical,1).hex(),IF_enabled=bool(flags&2),cpu_halted=halted,
                        halt_instruction=pc>=0x80000000 and read(ram+physical,1)==b'\xf4' and not flags&2 and halted==1)
                except (AssertionError,OSError,ValueError,struct.error) as error:row['CPU_observation_incomplete']=repr(error)
                finally:assert reader.nt.NtResumeProcess(handle)==0
            if row.get('latest6006',0)>row.get('latest6005',0)>0 and events['all_active_records_found'] and (exited or row.get('halt_instruction')):
                observations.append(row);result=dict(observed=True,evidence=observations,source='Native6006 after6005, FAT clean bit and CPU at HALT (or native emulator exit)',guest_memory_written=False)
                (case/'native-clean-shutdown.json').write_text(json.dumps(result,indent=2));return result
        observations.append(row);sample('waiting for native clean shutdown');time.sleep(5)
    result=dict(observed=False,evidence=observations,reason='Native shutdown evidence not complete within bounded host wait',guest_memory_written=False)
    (case/'native-clean-shutdown.json').write_text(json.dumps(result,indent=2));return result
