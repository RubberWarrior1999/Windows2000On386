"""Run SFC instrumentation only on an independent, protected-source clone."""
import argparse,hashlib,json,shutil,struct,time
from perf_storage_v59 import R,OUT,materialize,sha
import recover_windows_v57x as rec
from boot_profiles_v58 import run
from build_sfc_trace_v59 import OUT as TRACE,MAGIC,pefile
from perf_storage_objects_v59 import Memory

def observer(manifest):
    native=rec.summary;source=pefile.PE(str(TRACE/'sfc.dll'));base=manifest['image_base'];log=base+manifest['log_RVA'];expected=source.get_data(manifest['logger_RVA'],64)
    def summary(ram):
        result=native(ram);observations=[]
        if not result.get('kernel_present'):return result
        kernel=Memory(ram,int(result['CR3'],16))
        for process in result['processes']:
            if process['name'].lower()!='winlogon.exe':continue
            row={'pid':process['pid'],'preferred_SFC_base':hex(base)}
            try:
                ep=int(process['eprocess'],16);assert kernel.d(ep+0x9c)==process['pid']
                cr3=kernel.d(ep+0x18);mem=Memory(ram,cr3);row['process_CR3']=hex(cr3)
                if mem.read(log,16)!=MAGIC:raise ValueError('Trace marker is not mapped at preferred SFC base')
                if mem.read(base+manifest['logger_RVA'],64)!=expected:raise ValueError('SFC trace code identity unavailable/different')
                header=mem.read(log,192);lock,count,drops,handles_full=struct.unpack_from('<4I',header,16);assert count<=manifest['record_capacity'];records=[];unavailable=[]
                for i in range(count):
                    try:
                        raw=mem.read(log+4096+i*512,512);seq,ident,pid,tid,status,caller,argc=struct.unpack_from('<7I',raw)
                        assert seq==i+1 and pid==process['pid'] and argc<=11
                        site=next(s for s in manifest['sites'] if base+s['rva']+5==caller and s['id']==ident)
                        pathlen,copied=struct.unpack_from('<2I',raw,72);assert copied<=400 and copied%2==0 and copied<=pathlen
                        records.append(dict(sequence=seq,api=site['api'],PID=pid,TID=tid,NTSTATUS=hex(status),caller_RVA=hex(caller-base-5),arguments=list(struct.unpack_from('<'+'I'*argc,raw,28)),path=raw[80:80+copied].decode('utf-16le'),path_full_bytes=pathlen,raw_SHA256=hashlib.sha256(raw).hexdigest()))
                    except (ValueError,AssertionError,StopIteration,struct.error) as e:unavailable.append(dict(sequence=i+1,reason=str(e)))
                row.update(count=count,lock=lock,dropped=drops,handle_table_full=handles_full,records=records,unavailable=unavailable)
            except (ValueError,AssertionError,struct.error) as e:row['unavailable']=str(e)
            observations.append(row)
        result['SFC_trace']=observations
        return result
    return summary

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--label',default='am386-sfc-trace-r2');ap.add_argument('--seconds',type=int,default=900);ap.add_argument('--post-seconds',type=int,default=600);a=ap.parse_args();assert all(c.isalnum() or c=='-' for c in a.label)
    manifest=json.loads((TRACE/'manifest.json').read_text());tests=json.loads((TRACE/'tests.json').read_text());assert tests['status']=='PASS' and tests['output_SHA256']==sha(TRACE/'sfc.dll')==manifest['output_SHA256']
    case=OUT/'windows'/a.label;case.mkdir(parents=True,exist_ok=False);vm=case/'vm';vm.mkdir();source=R/'reports/performance-v58/protected-am386-explorer'
    identity=materialize(OUT/'storage/am386-checkpoint.json',vm/'disk.img');assert identity['SHA256']=='832ec9db058ea049ccbea594c7442a6104cdfeceb21ff6b6bfec23d05f581d88'
    shutil.copyfile(source/'86box.cfg',vm/'86box.cfg');shutil.copytree(source/'nvr',vm/'nvr')
    for path in vm.rglob('*'):
        if path.is_file():path.chmod(0o666)
    fs=rec.FAT16(vm/'disk.img')
    try:
        startup=next(p for p in fs.files if p.endswith('/B43PROBE.EXE'));before=hashlib.sha256(fs.content('/WINNT.1/SYSTEM32/NTOSKRNL.EXE')).hexdigest();assert before=='edab541dd609761620ae407d0275887203c9ea0a12f02e410ea77e6799dfa48e'
        assert hashlib.sha256(fs.content('/WINNT.1/SYSTEM32/SFC.DLL')).hexdigest()==manifest['source_SHA256']
    finally:fs.close()
    changes=[rec.install(vm/'disk.img','/WINNT.1/SYSTEM32/SFC.DLL',(TRACE/'sfc.dll').read_bytes()),rec.install(vm/'disk.img',startup,(OUT/'probe/probe.exe').read_bytes())]
    (case/'plan.json').write_text(json.dumps(dict(source=identity,changes=changes,kernel_initial_SHA256=before,native_SFC_policy_retained=True,config_SHA256=sha(vm/'86box.cfg'),ISO_attached=False,protected_changed=False,trace_manifest_SHA256=sha(TRACE/'manifest.json')),indent=2))
    old=rec.summary;rec.summary=observer(manifest)
    try:run(case,vm,'perf-v59-'+a.label,a.seconds,a.post_seconds)
    finally:rec.summary=old
    fs=rec.FAT16(vm/'disk.img')
    try:
        result={'files':{p:hashlib.sha256(fs.content(p)).hexdigest() for p in ['/WINNT.1/SYSTEM32/NTOSKRNL.EXE','/WINNT.1/SYSTEM32/SFC.DLL']},'logs':{p:fs.content(p).decode(errors='replace') for p in ['/B59LOAD.TXT','/B59APP.TXT'] if p in fs.files}}
    finally:fs.close()
    (case/'final-disk.json').write_text(json.dumps(result,indent=2));print(json.dumps(result,indent=2),flush=True)

if __name__=='__main__':main()
