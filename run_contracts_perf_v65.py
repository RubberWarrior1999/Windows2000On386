"""Independent hidden Windows clones; frozen functional reference never attached."""
import inspect,json,shutil,sys
from perf_storage_v59 import R,OUT as STORE,sha
from portable_arithmetic_proofs_v56 import dependency
import run_profile_perf_v63 as old
from observer_callers_reader_perf_v64 import Reader
ROOT=R/'reports/performance-v65'
if hasattr(sys.stdout,'reconfigure'):sys.stdout.reconfigure(errors='backslashreplace')

def main(trial):
    assert 1<=trial<=9
    out=ROOT/'windows'/('b'+str(trial));out.mkdir(exist_ok=False);case=STORE/'windows'/('v65-consumer-b'+str(trial))
    for name in ['profile.exe','build.json']:shutil.copyfile(ROOT/'windows'/name,out/name)
    build=json.loads((out/'build.json').read_text());assert sha(R/'guest_contracts_perf_v65.c')==build['source_SHA256']
    scope=dict(old.__dict__,OUT=out,CASE=case,Reader=Reader)
    def targets():
        rows=[];body=bytearray.fromhex(build['blobs']['function_A']);body[10:14]=(0x42001200).to_bytes(4,'little');alt=bytearray(body);alt[14:20]=bytes.fromhex(build['blobs']['window_B'])
        pe=dependency('pefile').PE(str(R/'reports/performance-v62/active/kernel32.dll'))
        for name,pc,raw in [('owned-original-entry',0x4200d55c,body),('owned-native-entry',0x4200d55c,alt),('owned-return',0x4200d57d,body[33:]),('original-K32-Increment',0x7c57b5c0,pe.get_data(0xb5c0,17))]:
            rows.append(dict(id=len(rows),module='v65-owned' if pc<0x70000000 else 'kernel32.dll',pc=pc,base=0x42000000 if pc<0x70000000 else 0x7c570000,RVA=pc-(0x42000000 if pc<0x70000000 else 0x7c570000),kind=name,bytes=bytes(raw[:32]).hex(),lifetime='owned_allocation_epoch' if pc<0x70000000 else 'permanent'))
        (out/'targets.json').write_text(json.dumps(rows,indent=2));(out/'targets.txt').write_text(''.join(f"{x['pc']:x} 0 {x['id']:x} {x['bytes']}\n" for x in rows))
    scope['targets']=targets
    address=build['phase_VA'];code=inspect.getsource(old.marker).replace('0x403000',hex(address));exec(compile(code,'v65-phase-marker','exec'),scope)
    code=inspect.getsource(old.run).replace('performance-v63/observer-calibration','performance-v64/observer-calibration-r2').replace('v63-profile-b1','v65-consumer-b'+str(trial)).replace('W2KV63Profile','W2KV65Consumer').replace('B63PROF.TXT','B65LAB.TXT').replace("='403000'","="+repr(format(address,'x'))).replace('0x63d00d','0x65d00d')
    anchor="before=binaries(vm/'disk.img');";assert code.count(anchor)==1
    code=code.replace(anchor,"config=vm/'86box.cfg';cfg=config.read_text();assert 'time_sync' not in cfg;config.write_text(cfg.replace('[Machine]\\n','[Machine]\\ntime_sync = disabled\\n'));"+anchor)
    anchor='    targets();reader=Reader();';assert code.count(anchor)==1
    extra="""    clock=json.loads((R/'reports/performance-v63/PIT-calibration-current.json').read_text());clock_path=Path(clock['path']);assert sha(clock_path/'build.json')==clock['build_SHA256']
    changes.extend([rec.install(vm/'disk.img','/V63PIT.SYS',(clock_path/'V63PIT.SYS').read_bytes()),rec.install(vm/'disk.img','/B65PIT.EXE',(clock_path/'pit-client.exe').read_bytes())])
    for log in ['/B65ROA.TXT','/B65ROB.TXT','/B63PIT.TXT']:changes.append(rec.install(vm/'disk.img',log,b'V65 NOT EXECUTED\\n'))
"""
    code=code.replace(anchor,extra+anchor)
    anchor="    after=binaries(vm/'disk.img');";assert code.count(anchor)==1
    extra="""    fs=rec.FAT16(vm/'disk.img')
    try:extra_logs={p:fs.content(p).decode(errors='replace') for p in ['/B65ROA.TXT','/B65ROB.TXT','/B63PIT.TXT']}
    finally:fs.close()
    (OUT/'extra-logs.json').write_text(json.dumps(extra_logs,indent=2))
"""
    code=code.replace(anchor,extra+anchor)
    exec(compile(code,'v65-source-bound-hidden-consumer-pilot','exec'),scope);scope['run']()

if __name__=='__main__':main(int(sys.argv[1]))
