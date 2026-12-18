"""Bound old CPU fields and tiny repeated video evidence, on one exact owned VM."""
import ctypes as C
from ctypes import wintypes as W
import gzip,hashlib,json,struct,sys,time
from run_original_boot_v66 import HistoricalReader,probe,state_disk,graceful_close,rec,Memory
from storage_budget_v66 import OUT
from perf_storage_v59 import sha

def bind(r,case):
 cs=r.pe.get_data(0x21d526,144);hlt=r.pe.get_data(0x40bf4,112)
 assert cs[:7]==bytes.fromhex('488b05639ea203') and r.pe.get_qword_at_rva(0x21d52d+0x3a29e63)==r.preferred+0x419d0c0
 assert bytes.fromhex('f6808c01000001') in cs and bytes.fromhex('c1e2048990fc000000') in cs and bytes.fromhex('66898806010000') in cs
 assert hlt[:7]==bytes.fromhex('488b059567c003') and r.pe.get_qword_at_rva(0x40bfb+0x3c06795)==r.preferred+0x419d0c0
 assert bytes.fromhex('f6809201000002') in hlt and bytes.fromhex('f6809101000002') in hlt and bytes.fromhex('83684401') in hlt
 result=dict(exe_SHA256=sha(r.exe),CPU_state_RVA=0x419d0c0,PC=68,CS_base=252,CS_selector=262,CR0=396,IF_high_byte=401,VM_low_byte=402,CS_function_RVA=0x21d526,CS_bytes=cs.hex(),HLT_function_RVA=0x40bf4,HLT_bytes=hlt.hex(),derivation='CPU-state GOT identity; real-mode selector<<4 stores CS base; CR0 PE test; HLT VM/IF tests followed by PC decrement')
 (case/'historical-CPU-layout.json').write_text(json.dumps(result,indent=2));return result

def main(number,seconds):
 case=OUT/'original-boot'/f'run{number:02d}';owner=json.loads((case/'owner.json').read_text());assert not (case/'result.json').exists();r=HistoricalReader();layout=bind(r,case)
 k=C.WinDLL('kernel32',use_last_error=True);u=C.WinDLL('user32',use_last_error=True);k.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];k.OpenProcess.restype=W.HANDLE;k.CloseHandle.argtypes=[W.HANDLE];k.WaitForSingleObject.argtypes=[W.HANDLE,W.DWORD];u.OpenDesktopW.argtypes=[W.LPCWSTR,W.DWORD,W.BOOL,W.DWORD];u.OpenDesktopW.restype=W.HANDLE;u.CloseDesktop.argtypes=[W.HANDLE]
 h=k.OpenProcess(0x100c10,False,owner['pid']);assert h;paused=False;rows=[];started=time.monotonic();video_files=sorted(case.glob('video-*.json'));device=json.loads(video_files[-1].read_text())['device'] if video_files else None;last=None;stable=0
 try:
  base=r.base(h);plan=json.loads((case/'plan.json').read_text());initial_disk=plan.get('before_disk') or state_disk();ram_bytes=plan.get('memory_bytes',32<<20);assert ram_bytes in [32<<20,128<<20];allocations=[z for z in probe.regions(h) if z.Type==0x20000 and z.Protect==4 and ram_bytes<=z.RegionSize<=ram_bytes+4096];assert len(allocations)==1;ram_pointer=allocations[0].BaseAddress
  (case/'historical-CR3-binding.json').write_text(json.dumps(r.CR3_binding,indent=2))
  while time.monotonic()-started<seconds and k.WaitForSingleObject(h,0)==258:
   quiet=plan.get('quiet_measurement_file')
   if quiet and __import__('pathlib').Path(quiet).exists():
    try:suppressed=json.loads(__import__('pathlib').Path(quiet).read_text()).get('quiet')
    except (ValueError,OSError):suppressed=True
    if suppressed:time.sleep(1);continue
   if device is None:
    files=sorted(case.glob('video-*.json'))
    if files:
     candidate=json.loads(files[-1].read_text());assert candidate['owner']['pid']==owner['pid'];device=candidate['device']
   assert r.nt.NtSuspendProcess(h)==0;paused=True;raw=probe.read(h,base+layout['CPU_state_RVA'],432);d=lambda i:struct.unpack_from('<I',raw,i)[0]
   row=dict(unix=time.time(),CPU_PC=d(68),CS_base=d(252),CR0=d(396),IF_enabled=bool(raw[401]&2),VM=bool(raw[402]&2),CS_selector=struct.unpack_from('<H',raw,262)[0],CR3=r.value(h,base,'cr3','<I')&~4095);linear=(d(68)+d(252))&0xffffffff;row['linear_PC']=linear
   if device:
    video=probe.read(h,device['vram'],0x40000);video_hash=hashlib.sha256(video).hexdigest();row['VRAM_SHA256']=video_hash
    if video_hash!=last:
     name=case/f'watch-{int(row["unix"])}.VRAM.gz';name.write_bytes(gzip.compress(video));assert gzip.decompress(name.read_bytes())==video;row['VRAM_archive']=str(name);last=video_hash
   if linear>=0x80000000 and row['CR0']&0x80000001==0x80000001 and not row['IF_enabled'] and not row['VM']:
    try:
     def physical32(at):
      assert 0<=at<=ram_bytes-4;return struct.unpack('<I',probe.read(h,ram_pointer+at,4))[0]
     pd=physical32(row['CR3']+(linear>>22)*4);assert pd&1
     if pd&128:at=(pd&0xffc00000)+(linear&0x3fffff)
     else:
      pt=physical32((pd&~4095)+((linear>>12)&1023)*4);assert pt&1;at=(pt&~4095)+(linear&4095)
     assert 0<=at<ram_bytes-16;opcode=probe.read(h,ram_pointer+at,min(16,4096-(linear&4095)));row['PC_bytes']=opcode.hex();row['kernel_HLT']=opcode[0]==0xf4 and row['CS_selector']&3==0
    except (KeyError,ValueError,AssertionError):row['kernel_HLT']=False
   assert r.nt.NtResumeProcess(h)==0;paused=False
   repair=json.loads(__import__('pathlib').Path(plan.get('WIN32K_repair_reference',OUT/'original-boot/win32k-length-repair.json')).read_text())
   with (__import__('pathlib').Path(plan.get('slot',__import__('reset_private_slot_v66').SLOT))/'disk.img').open('rb') as disk:
    disk.seek(repair['directory_offset']);record=disk.read(32)
   row['WIN32K_directory_record']=record.hex()
   if record[:11]==b'WIN32K  SYS':row['WIN32K_file_bytes']=struct.unpack_from('<I',record,28)[0]
   rows.append(row)
   with (case/'historical-watch.jsonl').open('a') as f:f.write(json.dumps(row)+'\n')
   required=plan.get('required_checkpoints',[1] if number==4 else [2,3])
   if not plan.get('observer_only',False) and row.get('kernel_HLT') and all((case/f'checkpoint-{s}.json').exists() for s in required):
    disk=state_disk();row['disk']=disk;clean=disk['latest6006']>disk['latest6005']>initial_disk['latest6005'] and disk['events_complete'] and disk['FAT_entry1']&0x8000 and not disk['boot25']&1
    stable=stable+1 if clean else 0
    if stable>=3:
     receipt=dict(observed=True,source='Exact historical CPU HLT with IF0,paging,ring0; three stable samples and native6006 after6005; both filesystem clean marks',evidence=rows[-3:],guest_memory_written=False)
     (case/'native-clean-shutdown-qualified.json').write_text(json.dumps(receipt,indent=2));desktop=u.OpenDesktopW(owner['desktop'],0,False,0xc7);assert desktop
     try:close=graceful_close(desktop,owner['pid'],h,k);assert close['process_exited'];(case/'qualified-stop-host-close.json').write_text(json.dumps(close,indent=2))
     finally:u.CloseDesktop(desktop)
     print('NATIVE_CLEAN_STOP_QUALIFIED',flush=True);return
   else:stable=0
   time.sleep(3)
  print('HISTORICAL_WATCH_COMPLETE',len(rows),'no native stop certificate',flush=True)
 finally:
  if paused:r.nt.NtResumeProcess(h)
  k.CloseHandle(h)
if __name__=='__main__':main(int(sys.argv[1]),int(sys.argv[2]))
