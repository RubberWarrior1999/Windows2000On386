"""Read-only, structurally bound SiS496 PCI register observations.

Register-derived IDE enablement is distinguished from actual port enumeration.
No arbitrary signature hit is accepted without a registered device pointer and
an exact-executable callback that reads the source-defined PCI array offset.
"""
import ctypes as C,hashlib,json,re,struct
from ctypes import wintypes as W
from perf_storage_v59 import R,sha
from portable_arithmetic_proofs_v56 import dependency
from recover_windows_v57x import NT4
import device_text_v58 as video

def capture(handle):
    probe=video.probe;exe=NT4/'emulator52/86Box.exe';assert sha(exe)=='3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9'
    pe=dependency('pefile').PE(str(exe));cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64);md.detail=True
    regions=list(probe.regions(handle));bases=[]
    for base in {r.AllocationBase for r in regions if r.Type==0x1000000}:
        try:
            b=probe.read(handle,base,4096);offset=int.from_bytes(b[60:64],'little')
            if b[:2]==b'MZ' and offset<3500 and struct.unpack_from('<I',b,offset+8)[0]==pe.FILE_HEADER.TimeDateStamp:bases.append(base)
        except (OSError,struct.error):pass
    assert len(bases)==1;image=bases[0]
    executable=lambda addr:any(s.Characteristics&0x20000000 and image+s.VirtualAddress<=addr<image+s.VirtualAddress+s.Misc_VirtualSize for s in pe.sections)
    globals_data=[]
    for s in pe.sections:
        if s.Characteristics&0x80000000:
            globals_data.append((image+s.VirtualAddress,probe.read(handle,image+s.VirtualAddress,s.Misc_VirtualSize)))
    budget=0;found=[]
    for r in regions:
        if r.Type!=0x20000 or r.Protect!=4 or not 4096<=r.RegionSize<=16*2**20:continue
        budget+=r.RegionSize
        if budget>256*2**20:break
        try:data=probe.read(handle,r.BaseAddress,r.RegionSize)
        except OSError:continue
        for match in re.finditer(b'\x39\x10\x96\x04',data):
            at=match.start();start=at-131
            if start<0 or at+256>len(data):continue
            config=data[at:at+256];device=r.BaseAddress+start
            if config[8]!=2 or config[11]!=6 or data[start+2]>=32:continue
            bindings=[]
            for address,blob in globals_data:
                for pointer in re.finditer(re.escape(struct.pack('<Q',device)),blob):
                    pos=pointer.start()
                    if pos<8 or pos+24>len(blob) or (address+pos)%8:continue
                    write,read=struct.unpack_from('<QQ',blob,pos+8)
                    if not executable(write) or not executable(read):continue
                    ops=list(md.disasm(probe.read(handle,read,96),read));prefix=[];array_read=False
                    for i in ops:
                        prefix.append(dict(RVA=i.address-image,bytes=i.bytes.hex(),text=i.mnemonic+' '+i.op_str))
                        array_read|=any(o.type==cs.x86_const.X86_OP_MEM and o.mem.disp==131 for o in i.operands)
                        if i.mnemonic=='ret':break
                    if array_read:bindings.append(dict(global_registration_RVA=address+pos-8-image,header=blob[pos-8:pos].hex(),write_callback_RVA=write-image,read_callback_RVA=read-image,read_callback=prefix))
            if not bindings:continue
            reg58,reg59=config[0x58],config[0x59];swap=bool(reg59&2);enabled=bool(reg59&1)
            found.append(dict(device_pointer=hex(device),pci_slot=data[start+2],pci_config=config.hex(),register_58=reg58,register_59=reg59,registration_bindings=bindings,
                source_derived_IDE=dict(global_enable=enabled,channels_swapped=swap,primary_enabled=enabled and not bool(reg58&(0x40 if swap else 0x80)),secondary_enabled=enabled and not bool(reg58&(0x80 if swap else 0x40)),primary_base=0x170 if swap else 0x1f0,secondary_base=0x1f0 if swap else 0x170),
                actual_IO_handler_bindings_verified=False,guest_PnP_enumeration_verified=False))
    return dict(exact_executable_SHA256=sha(exe),source_SHA256=sha(R/'86box-v5.2-uart-src/src/chipset/sis_85c496.c'),PCI_registration_source_SHA256=sha(R/'86box-v5.2-uart-src/src/pci.c'),heap_scan_bytes=budget,verified_devices=found,complete=len(found)==1,guest_writes=False)

def observe(handle,result,elapsed,case):
    phase='stop' if result.get('bugcheck',['0x0'])[0]!='0x0' else 'kernel' if result.get('kernel_present') else 'bios'
    target=case/('chipset-'+phase+'.json')
    if target.exists():return
    nt=C.WinDLL('ntdll');nt.NtSuspendProcess.argtypes=[W.HANDLE];nt.NtSuspendProcess.restype=C.c_long;nt.NtResumeProcess.argtypes=[W.HANDLE];nt.NtResumeProcess.restype=C.c_long
    assert nt.NtSuspendProcess(handle)==0
    try:
        try:record=capture(handle);record.update(elapsed=elapsed,phase=phase,bugcheck=result.get('bugcheck'),frozen_for_observation=True)
        except Exception as error:record=dict(status='INSTRUMENTATION_NOT_CERTIFIED',error=type(error).__name__+': '+str(error),phase=phase,elapsed=elapsed)
        target.write_text(json.dumps(record,indent=2));print('Read-only chipset',phase,'devices',len(record.get('verified_devices',[])),flush=True)
    finally:assert nt.NtResumeProcess(handle)==0
