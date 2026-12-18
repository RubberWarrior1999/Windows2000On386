"""Three bounded cold boots of source-aligned recovery on an independent disk."""
import hashlib,json,shutil,sys
from perf_storage_v59 import R,OUT,materialize,sha,pack,compress_trace
from recover_windows_v57x import FAT16,install
from boot_profiles_v58 import run

def identities(disk):
    fs=FAT16(disk)
    try:return {p:hashlib.sha256(fs.content(p)).hexdigest() for p in ['/WINNT.1/SYSTEM32/NTOSKRNL.EXE','/WINNT.1/SYSTEM32/NTDLL.DLL','/WINNT.1/SYSTEM32/KERNEL32.DLL','/WINNT.1/SYSTEM32/VGA.DLL','/WINNT.1/SYSTEM32/SFC.DLL','/WINNT.1/DRIVER~1/I386/SP4.CAB']}
    finally:fs.close()

def main():
    if '--resume' in sys.argv:return resume()
    case=OUT/'windows/am386-source-aligned-reboots';case.mkdir(exist_ok=False);vm=case/'vm';vm.mkdir();base=R/'reports/performance-v58/protected-am386-explorer';staged=OUT/'persistence/source-aligned';m=json.loads((staged/'manifest.json').read_text());assert m['roundtrip_verified'] and sha(staged/'SP4.CAB')==m['output_CAB_SHA256']
    clone=materialize(OUT/'storage/am386-checkpoint.json',vm/'disk.img');assert clone['SHA256']=='832ec9db058ea049ccbea594c7442a6104cdfeceb21ff6b6bfec23d05f581d88';shutil.copyfile(base/'86box.cfg',vm/'86box.cfg');shutil.copytree(base/'nvr',vm/'nvr')
    for p in vm.rglob('*'):
        if p.is_file():p.chmod(0o666)
    initial=identities(vm/'disk.img');assert initial['/WINNT.1/SYSTEM32/NTOSKRNL.EXE']==m['kernel_SHA256'];assert initial['/WINNT.1/SYSTEM32/SFC.DLL']=='6088929b5e68c3bfb1961a724b7c5d9cbd2b95986dd0bdf807a736d5a4ddc8d6'
    fs=FAT16(vm/'disk.img')
    try:startup=next(p for p in fs.files if p.endswith('/B43PROBE.EXE'))
    finally:fs.close()
    changes=[install(vm/'disk.img','/WINNT.1/DRIVER~1/I386/SP4.CAB',(staged/'SP4.CAB').read_bytes()),install(vm/'disk.img',startup,(OUT/'probe/probe.exe').read_bytes())]
    (case/'plan.json').write_text(json.dumps(dict(clone=clone,initial=initial,changes=changes,native_SFC_DLL_unchanged=True,SFC_disable_unchanged=True,forced_scan=False,ISO_attached=False,Strict_changed=False,protected_changed=False,config_SHA256=sha(vm/'86box.cfg'),scope='Three early-boot persistence observations. Each boot ends in a stopped capture and power-off, not a clean Windows restart. This is not the prolonged-load/stability certificate.'),indent=2))
    boots(case,vm,m,initial,[])

def resume():
    case=OUT/'windows/am386-source-aligned-reboots';plan=json.loads((case/'plan.json').read_text());progress=json.loads((case/'progress.json').read_text());assert not progress['complete'];rows=progress['boots'];assert rows and all(r['stopped_snapshot'] and r['kernel_persisted'] for r in rows)
    m=json.loads((OUT/'persistence/source-aligned/manifest.json').read_text());assert identities(case/'vm/disk.img')==rows[-1]['after']
    archive=json.loads((case/('boot%02d'%rows[-1]['boot'])/'disk-CAS.json').read_text());assert sha(case/'vm/disk.img')==archive['SHA256']
    boots(case,case/'vm',m,plan['initial'],rows)

def boots(case,vm,m,initial,rows):
    for n in range(len(rows)+1,4):
        attempt=case/('boot%02d'%n);attempt.mkdir(exist_ok=True);assert not (attempt/'result.json').exists();label='perf-v59-am386-source-aligned-boot%02d'%n;assert not (R/'reports'/label).exists()
        # The historical harness replaces its imported main with generated code.
        # Each boot needs the original module source, as a fresh process would.
        sys.modules.pop('boot_86box_private_v14',None)
        (attempt/'configuration-before.json').write_text(json.dumps(dict(config=(vm/'86box.cfg').read_text(),NVR={p.name:sha(p) for p in (vm/'nvr').iterdir() if p.is_file()}),indent=2))
        before=identities(vm/'disk.img');run(attempt,vm,label,720,180);result=json.loads((attempt/'result.json').read_text());after=identities(vm/'disk.img');frozen=result.get('stopped_snapshot') is True
        row=dict(boot=n,before=before,after=after,classification=result.get('classification'),stopped_snapshot=frozen,kernel_persisted=after['/WINNT.1/SYSTEM32/NTOSKRNL.EXE']==m['kernel_SHA256'],SFC_original=after['/WINNT.1/SYSTEM32/SFC.DLL']==initial['/WINNT.1/SYSTEM32/SFC.DLL'],runtime=label,full_stability_certified=False,normal_shutdown_tested=False)
        if frozen:
            archive=attempt/'disk-CAS.json';pack(vm/'disk.img',OUT/'storage/objects',archive);row['disk_manifest_SHA256']=sha(archive);row['RAM_archive']=compress_trace(R/'reports'/label/'guest-ram.bin',attempt/'guest-ram.bin.gz')
        rows.append(row);(attempt/'persistence.json').write_text(json.dumps(row,indent=2));(case/'progress.json').write_text(json.dumps(dict(boots=rows,production_promoted=False,complete=len(rows)==3),indent=2));print('COLD BOOT',n,'kernel persisted',row['kernel_persisted'],'SFC original',row['SFC_original'],flush=True)
        if not frozen or not row['kernel_persisted'] or result.get('bugcheck',['0x0'])[0]!='0x0':break

if __name__=='__main__':main()
