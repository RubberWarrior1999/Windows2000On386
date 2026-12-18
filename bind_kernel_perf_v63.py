"""Bind NT5 scalar fields and the PIT-backed QPC route to exact local images."""
import json
from perf_storage_v59 import R,sha
from portable_arithmetic_proofs_v56 import dependency
OUT=R/'reports/performance-v63'

def main():
    pefile=dependency('pefile');csmod=dependency('capstone');cs=csmod.Cs(csmod.CS_ARCH_X86,csmod.CS_MODE_32)
    files={n:R/'reports/performance-v62/active'/n for n in ['ntoskrnl.exe','hal.dll','kernel32.dll','ntdll.dll']}
    expected={'ntoskrnl.exe':'edab541dd609761620ae407d0275887203c9ea0a12f02e410ea77e6799dfa48e','hal.dll':'7c040e3792dbbbccab173e845da9a86bb8e753f2de07f007efba625a18be0d1a','kernel32.dll':'a910aad800e041dd4f25f5838db57de674b4ef449eac79c1b513fe28a0a50ce6','ntdll.dll':'6ae6e14a32055a951e687afbf55478da3c8cb9ced95850186132e6247b898e5f'}
    for n,p in files.items():assert sha(p)==expected[n]
    pes={n:pefile.PE(str(p)) for n,p in files.items()}
    def symbol(module,name):return next(s.address for s in pes[module].DIRECTORY_ENTRY_EXPORT.symbols if s.name==name.encode())
    anchors=[]
    for name,size in [('KeGetCurrentThread',6),('KeQueryPriorityThread',11),('PsGetCurrentProcessId',13),('PsGetCurrentThreadId',13),('KeSetBasePriorityThread',55),('KeSetPriorityThread',49),('KeUpdateRunTime',208)]:
        at=symbol('ntoskrnl.exe',name);raw=pes['ntoskrnl.exe'].get_data(at,size)
        anchors.append(dict(export=name,RVA=at,bytes=raw.hex(),assembly=[dict(RVA=i.address,bytes=i.bytes.hex(),text=i.mnemonic+' '+i.op_str) for i in cs.disasm(raw,at)]))
    text='\n'.join(i['text'] for a in anchors for i in a['assembly'])
    for required in ['movsx eax, byte ptr [eax + 0x33]','movsx ebx, byte ptr [ecx + 0x68]','mov byte ptr [ecx + 0x6b], al','inc dword ptr [ebx + 0x138]','inc dword ptr [ebx + 0x13c]']:
        assert required in text,required
    hal=pes['hal.dll'];at=symbol('hal.dll','KeQueryPerformanceCounter');raw=hal.get_data(at,0xf8)
    h=list(cs.disasm(raw,at));htext='\n'.join(i.mnemonic+' '+i.op_str for i in h)
    for required in ['out 0x43, al','in al, 0x40','mov dword ptr [ecx], 0x1234de']:
        assert required in htext
    descriptor=pes['ntoskrnl.exe'].OPTIONAL_HEADER.DATA_DIRECTORY[6]
    result=dict(status='PARTIAL_NT5_SOURCE_FIELD_BINDING_NOT_CONTINUOUS_SCHEDULER_CERTIFICATE',images=expected,
        kernel_CodeView=[dict(type=d.struct.Type,data=pes['ntoskrnl.exe'].get_data(d.struct.AddressOfRawData,d.struct.SizeOfData).hex()) for d in getattr(pes['ntoskrnl.exe'],'DIRECTORY_ENTRY_DEBUG',[])],
        fields={'PCR_CurrentThread':dict(address=0xffdff124,type='pointer32',source='KeGetCurrentThread'),
            'ETHREAD_Cid_UniqueProcess':dict(offset=0x1e0,type='HANDLE32',source='PsGetCurrentProcessId'),
            'ETHREAD_Cid_UniqueThread':dict(offset=0x1e4,type='HANDLE32',source='PsGetCurrentThreadId'),
            'KTHREAD_Priority':dict(offset=0x33,type='signed byte',source='KeQueryPriorityThread MOVSX'),
            'KTHREAD_BasePriority':dict(offset=0x68,type='signed byte',source='KeSetBasePriorityThread MOVSX'),
            'KTHREAD_Quantum_raw':dict(offset=0x6b,type='byte; signed consumer interpretation not yet qualified',source='KeSetPriorityThread byte store'),
            'KTHREAD_KernelTime':dict(offset=0x138,type='DWORD scheduler-accounted ticks',source='KeUpdateRunTime'),
            'KTHREAD_UserTime':dict(offset=0x13c,type='DWORD scheduler-accounted ticks',source='KeUpdateRunTime')},
        anchors=anchors,PIT_QPC=dict(HAL_export_RVA=at,code=raw.hex(),assembly=htext,frequency=1193182,latches_channel0=True,direct_Ring3_port_access=False,independent_direct_PIT_fixture_pending=True),
        no_XP_offsets_imported=True,continuous_Ready_Running_Waiting_intervals_certified=False,
        ContextSwitches_field_certified=False,thread_creation_generation_qualified=False,
        exact_swap_execution_boundaries_qualified=False,unknown_time_is_zero=False,
        note='A frozen scalar sample is not a duration. A KTHREAD Running state includes possible IRQ/DPC execution. APC process attachment, process/thread generation and deferred model TSC commit still require a qualified observer.')
    target=OUT/'kernel-adapter.json';assert not target.exists();target.write_text(json.dumps(result,indent=2));print('NT5_SOURCE_BOUND_FIELDS',len(result['fields']),'HAL_PIT_CLOCK',at)

if __name__=='__main__':main()
