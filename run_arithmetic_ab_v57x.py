"""Independent fresh boot for each arithmetic arm; original graphics in both."""
import hashlib,json,shutil,subprocess,sys
import recover_windows_v57x as recovery
R=recovery.R;O=recovery.O;OUT=O/'arithmetic-AB';BASE=O/'native-functional-baseline'

def build_probe():
    compiler=R.parent/'StreetChaves_1.5A/reconstruccion_cpp/herramientas/w64devkit/bin/i686-w64-mingw32-gcc.exe'
    target=OUT/'B57PROBE.EXE';source=R/'guest_arithmetic_ab_v57x.c'
    if target.exists() and (OUT/'probe-build.json').exists():
        prior=json.loads((OUT/'probe-build.json').read_text())
        assert prior['source_sha256']==hashlib.sha256(source.read_bytes()).hexdigest()
        assert prior['sha256']==hashlib.sha256(target.read_bytes()).hexdigest()
        return target
    args=[str(compiler),'-march=i386','-mno-sse','-mno-mmx','-O2','-fno-builtin','-fno-stack-protector','-nostdlib','-Wl,--subsystem,windows','-Wl,--entry,_start@0','-o',str(target),str(source),'-lkernel32']
    p=subprocess.run(args,capture_output=True,text=True,creationflags=0x08000000)
    assert p.returncode==0,p.stderr
    (OUT/'probe-build.json').write_text(json.dumps(dict(arguments=args,source_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),sha256=hashlib.sha256(target.read_bytes()).hexdigest(),stderr=p.stderr),indent=2))
    return target

def main(arm,case_name=None):
    assert arm in ('A','B');OUT.mkdir(parents=True,exist_ok=True);probe=build_probe()
    case_name=case_name or arm;assert case_name.replace('-','').isalnum()
    case=OUT/case_name;case.mkdir(exist_ok=False);vm=case/'vm';vm.mkdir()
    checkpoint=json.loads((BASE/'checkpoint.json').read_text());digest=recovery.locked_copy(BASE/'disk.img',vm/'disk.img');assert digest==checkpoint['disk_sha256']
    shutil.copyfile(BASE/'86box.cfg',vm/'86box.cfg');shutil.copytree(BASE/'nvr',vm/'nvr')
    fs=recovery.FAT16(vm/'disk.img')
    try:
        startups=[p for p in fs.files if p.endswith('/B43PROBE.EXE')];assert len(startups)==1,startups
        kernel32=fs.content('/WINNT.1/SYSTEM32/KERNEL32.DLL');assert hashlib.sha256(kernel32).hexdigest()=='a910aad800e041dd4f25f5838db57de674b4ef449eac79c1b513fe28a0a50ce6'
        graphics={p:hashlib.sha256(fs.content(p)).hexdigest() for p in ['/WINNT.1/SYSTEM32/WIN32K.SYS','/WINNT.1/SYSTEM32/VGA.DLL','/WINNT.1/SYSTEM32/DRIVERS/VIDEOPRT.SYS']}
    finally:fs.close()
    changes=[recovery.install(vm/'disk.img',startups[0],probe.read_bytes())]
    if arm=='B':
        manifest=json.loads((OUT/'components/manifest.json').read_text());raw=(OUT/'components/kernel32.dll').read_bytes();assert hashlib.sha256(raw).hexdigest()==manifest['sha256']
        changes.append(recovery.install(vm/'disk.img','/WINNT.1/SYSTEM32/KERNEL32.DLL',raw))
    plan=dict(arm=arm,base_sha256=digest,changes=changes,graphics=graphics,configuration_sha256=hashlib.sha256((vm/'86box.cfg').read_bytes()).hexdigest(),
      ISO_changed=False,strict_reference_changed=False,hardware_scope='WinChip2A recovery control only; not Am386/486 performance')
    (case/'plan.json').write_text(json.dumps(plan,indent=2));recovery.VM=vm;label='v57x-arithmetic-'+case_name
    recovery.run(label,420,post_logon_seconds=150)
    boot=json.loads((R/'reports'/label/'result.json').read_text());fs=recovery.FAT16(vm/'disk.img');artifacts={}
    try:
        for path in ['/B57AB.TXT','/B57DATA.BIN']:
            if path in fs.files:
                raw=fs.content(path);(case/path[1:]).write_bytes(raw);artifacts[path]=dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
    finally:fs.close()
    log=(case/'B57AB.TXT').read_text() if (case/'B57AB.TXT').exists() else ''
    passed='END V57X ARITHMETIC AB PASS' in log and boot.get('bugcheck',['?'])[0]=='0x0'
    (case/'result.json').write_text(json.dumps(dict(status='GUEST_COMPONENT_PASS' if passed else 'INCOMPLETE_OR_FAILED',plan=plan,boot=boot,artifacts=artifacts,log=log,production_promoted=False),indent=2))
    print('ARITHMETIC',arm,'PASS' if passed else 'INCOMPLETE_OR_FAILED',log,flush=True)

if __name__=='__main__':main(sys.argv[1],sys.argv[2] if len(sys.argv)>2 else None)
