"""Read-only source-bound IDE boards and active port-table cross-checks.

Candidate structures require callbacks in the exact executable, coherent driver
backlinks and two-channel port-table agreement. No guest or device writes.
"""
import ctypes as C,json,re,struct
from ctypes import wintypes as W
from perf_storage_v59 import R,sha
from portable_arithmetic_proofs_v56 import dependency
from recover_windows_v57x import NT4
import device_text_v58 as video

def capture(handle):
    probe=video.probe;exe=NT4/'emulator52/86Box.exe';assert sha(exe)=='3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9'
    pe=dependency('pefile').PE(str(exe));regions=list(probe.regions(handle));bases=[]
    for base in {r.AllocationBase for r in regions if r.Type==0x1000000}:
        try:
            b=probe.read(handle,base,4096);off=int.from_bytes(b[60:64],'little')
            if b[:2]==b'MZ' and off<3500 and struct.unpack_from('<I',b,off+8)[0]==pe.FILE_HEADER.TimeDateStamp:bases.append(base)
        except (OSError,struct.error):pass
    assert len(bases)==1;image=bases[0]
    executable=lambda p:any(s.Characteristics&0x20000000 and image+s.VirtualAddress<=p<image+s.VirtualAddress+s.Misc_VirtualSize for s in pe.sections)
    globals_data=[(image+s.VirtualAddress,probe.read(handle,image+s.VirtualAddress,s.Misc_VirtualSize)) for s in pe.sections if s.Characteristics&0x80000000]
    heaps=[];budget=0
    for r in regions:
        if r.Type!=0x20000 or r.Protect!=4 or not 4096<=r.RegionSize<=16*2**20:continue
        budget+=r.RegionSize
        if budget>256*2**20:break
        try:heaps.append((r.BaseAddress,probe.read(handle,r.BaseAddress,r.RegionSize)))
        except OSError:pass
    boards=[];headers=[]
    for base,data in heaps:
        for port,control,irq in [(0x1f0,0x3f6,14),(0x170,0x376,15)]:
            for m in re.finditer(re.escape(struct.pack('<HH',port,control)),data):
                at=m.start()-2
                if at<0 or at+112>len(data) or (base+at)%8:continue
                raw=data[at:at+112];bit32,current,line,inited,diag,ata=struct.unpack_from('<6i',raw,8)
                if bit32 in [0,1] and inited==1:
                    headers.append(dict(pointer=hex(base+at),port=port,header=raw.hex(),fields=[bit32,current,line,inited,diag,ata],raw_candidate_only=True))
                if bit32 not in [0,1] or not 0<=current<4 or line!=irq or inited!=1 or ata not in [0,1]:continue
                ptr=base+at;drives=[]
                try:
                    for index,dp in enumerate(struct.unpack_from('<QQ',raw,88)):
                        if not dp:raise ValueError('Missing drive structure')
                        d=probe.read(handle,dp,168);kind,board=struct.unpack_from('<ii',d,4);channel=struct.unpack_from('<i',d,32)[0]
                        # The unpopulated slave can be IDE_HDD_SHADOW (5) or
                        # IDE_ATAPI_SHADOW (6), sharing its master's taskfile.
                        if kind not in [0,1,2,5,6] or board!=current//2 or channel!=board*2+index:raise ValueError('Drive backlink mismatch')
                        tfptr=struct.unpack_from('<Q',d,152)[0];tf=probe.read(handle,tfptr,12)
                        drives.append(dict(pointer=hex(dp),type=kind,board=board,channel=channel,selected=d[0],command=d[1],irqstat=struct.unpack_from('<i',d,12)[0],HDD_number=struct.unpack_from('<i',d,28)[0],CHS=list(struct.unpack_from('<III',d,68)),configured_SPT_HPC=list(struct.unpack_from('<II',d,56)),taskfile=dict(pointer=hex(tfptr),bytes=tf.hex(),status=tf[4],error=tf[5],sector=tf[6],drive_select=tf[7])))
                except (OSError,ValueError,struct.error):continue
                # Find actual io_t nodes carrying this board as priv.
                nodes={}
                for hb,hd in heaps:
                    for n in re.finditer(re.escape(struct.pack('<Q',ptr)),hd):
                        start=n.start()-48
                        if start<0 or start+72>len(hd) or (hb+start)%8:continue
                        q=struct.unpack_from('<9Q',hd,start)
                        if executable(q[0]) and executable(q[3]) and all(not x or executable(x) for x in q[:6]):nodes[hb+start]=q
                if not nodes:continue
                refs=[]
                for node,q in nodes.items():
                    for ga,gd in globals_data:
                        for n in re.finditer(re.escape(struct.pack('<Q',node)),gd):
                            if not (ga+n.start())%8:refs.append((ga+n.start(),node))
                if not refs:continue
                boards.append(dict(pointer=hex(ptr),port=port,control=control,irq=irq,devctl=raw[0],bit32=bit32,current_device=current,drives=drives,nodes={hex(n):dict(callback_RVAs=[x-image if x else None for x in q[:6]],prev=hex(q[7]),next=hex(q[8])) for n,q in nodes.items()},_nodes=nodes,_refs=refs))
    arrays=[];tested=set()
    if len(boards)==2 and {b['port'] for b in boards}=={0x1f0,0x170}:
        for g,node in boards[0]['_refs']:
            for port in list(range(boards[0]['port'],boards[0]['port']+8))+[boards[0]['control'],boards[0]['control']+1]:
                start=g-port*8
                if start in tested:continue
                tested.add(start)
                if not any(a<=start and start+65536*8<=a+len(d) for a,d in globals_data):continue
                try:
                    entries=[]
                    for b in boards:
                        for p in list(range(b['port'],b['port']+8))+[b['control'],b['control']+1]:
                            n=struct.unpack('<Q',probe.read(handle,start+p*8,8))[0]
                            if n not in b['_nodes']:raise ValueError('Not a complete registered port table')
                            entries.append(dict(port=hex(p),node=hex(n),board=b['pointer']))
                    arrays.append(dict(table_RVA=start-image,entries=entries))
                except (OSError,ValueError,struct.error):pass
    for b in boards:b.pop('_nodes');b.pop('_refs')
    return dict(executable_SHA256=sha(exe),observer_SHA256=sha(__file__),source_SHA256={p:sha(R/'86box-v5.2-uart-src/src'/p) for p in ['disk/hdc_ide.c','include/86box/hdc_ide.h','io.c']},heap_scan_bytes=budget,raw_board_headers=headers,boards=boards,coherent_full_port_tables=arrays,status='STRUCTURAL_PORT_TABLE_MATCH' if arrays else 'INCOMPLETE_INSTRUMENTATION',compiled_layout_independently_proved=False,guest_PnP_resources_complete=False,guest_writes=False,limits='Source-defined Win64 layouts and structural cross-checks. The head and tail arrays can be identical for single-handler ports. No IRQ delivery, DMA or Windows IRP success is inferred.')

def observe(handle,result,elapsed,case):
    if not result.get('kernel_present'):return
    phase='stop' if result.get('bugcheck',['0x0'])[0]!='0x0' else 'kernel';target=case/('IDE-'+phase+'.json')
    if target.exists():return
    nt=C.WinDLL('ntdll');nt.NtSuspendProcess.argtypes=[W.HANDLE];nt.NtSuspendProcess.restype=C.c_long;nt.NtResumeProcess.argtypes=[W.HANDLE];nt.NtResumeProcess.restype=C.c_long
    assert nt.NtSuspendProcess(handle)==0
    try:
        try:r=capture(handle);r.update(elapsed=elapsed,phase=phase,frozen_for_observation=True)
        except Exception as e:r=dict(status='INSTRUMENTATION_ERROR',error=type(e).__name__+': '+str(e))
        target.write_text(json.dumps(r,indent=2));print('IDE observer',phase,r['status'],flush=True)
    finally:assert nt.NtResumeProcess(handle)==0
