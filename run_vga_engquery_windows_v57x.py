"""Fresh checkpoint copy; only experimental VGA plus a graphics probe."""
import hashlib,json,shutil,subprocess
import recover_windows_v57x as recovery
from build_vga_engquery_v57x import OUT
R=recovery.R;O=recovery.O

def main():
    manifest=json.loads((OUT/'manifest.json').read_text());tests=json.loads((OUT/'tests.json').read_text());assert tests['status'].startswith('PASS')
    source=R/'guest_graphics_engquery_v57x.c';exe=OUT/'graphics-probe.exe';compiler=R.parent/'StreetChaves_1.5A/reconstruccion_cpp/herramientas/w64devkit/bin/i686-w64-mingw32-gcc.exe'
    args=[str(compiler),'-march=i386','-mno-sse','-mno-mmx','-O2','-fno-builtin','-fno-stack-protector','-nostdlib','-Wl,--subsystem,windows','-Wl,--entry,_start@0','-o',str(exe),str(source),'-lkernel32','-lgdi32','-luser32']
    p=subprocess.run(args,capture_output=True,text=True,creationflags=0x08000000);assert p.returncode==0,p.stderr
    case=OUT/'windows-native';case.mkdir(exist_ok=False);vm=case/'vm';vm.mkdir();base=O/'native-functional-baseline';checkpoint=json.loads((base/'checkpoint.json').read_text())
    digest=recovery.locked_copy(base/'disk.img',vm/'disk.img');assert digest==checkpoint['disk_sha256'];shutil.copyfile(base/'86box.cfg',vm/'86box.cfg');shutil.copytree(base/'nvr',vm/'nvr')
    fs=recovery.FAT16(vm/'disk.img')
    try:startup=next(p for p in fs.files if p.endswith('/B43PROBE.EXE'))
    finally:fs.close()
    raw=(OUT/'vga.dll').read_bytes();assert hashlib.sha256(raw).hexdigest()==manifest['sha256']
    changes=[recovery.install(vm/'disk.img','/WINNT.1/SYSTEM32/VGA.DLL',raw),recovery.install(vm/'disk.img',startup,exe.read_bytes())]
    (case/'plan.json').write_text(json.dumps(dict(base_sha256=digest,changes=changes,configuration_sha256=hashlib.sha256((vm/'86box.cfg').read_bytes()).hexdigest(),probe_source_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
      original_WIN32K_and_VIDEOPRT=True,arithmetic_v57_added=False,loader_changed=False,ISO_changed=False),indent=2))
    recovery.VM=vm;recovery.run('v57x-vga-engquery-native',420,post_logon_seconds=150)
    boot=json.loads((R/'reports/v57x-vga-engquery-native/result.json').read_text());fs=recovery.FAT16(vm/'disk.img')
    try:log=fs.content('/B57GDI.TXT').decode(errors='replace') if '/B57GDI.TXT' in fs.files else '';driver_sha=hashlib.sha256(fs.content('/WINNT.1/SYSTEM32/VGA.DLL')).hexdigest()
    finally:fs.close()
    (case/'B57GDI.TXT').write_text(log);passed='END ENGQUERY VGA GRAPHICS PASS' in log and boot.get('bugcheck',['?'])[0]=='0x0' and driver_sha==manifest['sha256']
    (case/'result.json').write_text(json.dumps(dict(status='GRAPHICS_PROBE_PASS' if passed else 'INCOMPLETE_OR_FAILED',boot=boot,log=log,driver_sha256=driver_sha,query_runtime_state_pending=True,production_promoted=False),indent=2));print('ENGQUERY WINDOWS',passed,log,flush=True)

if __name__=='__main__':main()
