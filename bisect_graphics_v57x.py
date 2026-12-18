"""One controlled graphics subset per fresh Explorer-checkpoint disk."""
import hashlib,json,shutil,sys
from pathlib import Path
import recover_windows_v57x as recovery
R=recovery.R;O=recovery.O;BASE=O/'native-functional-baseline'
GUEST={'win32k':'/WINNT.1/SYSTEM32/WIN32K.SYS','vga':'/WINNT.1/SYSTEM32/VGA.DLL','videoprt':'/WINNT.1/SYSTEM32/DRIVERS/VIDEOPRT.SYS'}
FILES={'win32k':'win32k.sys','vga':'vga.dll','videoprt':'videoprt.sys'}
def main(label,names):
    assert set(names)<=set(GUEST) and len(names)==len(set(names));case=O/'graphics-bisection'/label;case.mkdir(parents=True,exist_ok=False)
    vm=case/'vm';vm.mkdir();manifest=json.loads((BASE/'checkpoint.json').read_text())
    source_hash=recovery.locked_copy(BASE/'disk.img',vm/'disk.img');assert source_hash==manifest['disk_sha256']
    shutil.copyfile(BASE/'86box.cfg',vm/'86box.cfg');shutil.copytree(BASE/'nvr',vm/'nvr');changes=[]
    for name in names:
        source=O/'native-graphics'/(FILES[name]+'.before');changes.append(recovery.install(vm/'disk.img',GUEST[name],source.read_bytes()))
    # WIN32K backup already contains the checksum/complement for the repaired
    # kernel. No other profile's identity selector or offsets are copied.
    plan=dict(base_sha256=source_hash,modified_components=names,changes=changes,configuration_sha256=hashlib.sha256((vm/'86box.cfg').read_bytes()).hexdigest(),
        original_diagnostic=True,arithmetic_v57_added=False,ISO_changed=False,strict_reference_changed=False)
    (case/'plan.json').write_text(json.dumps(plan,indent=2))
    recovery.VM=vm;recovery.run('v57x-graphics-'+label,240)
    result=json.loads((R/'reports'/('v57x-graphics-'+label)/'result.json').read_text())
    names_seen=[p['name'].lower() for p in result.get('processes',[])];verdict='EXPLORER_OBSERVED' if 'explorer.exe' in names_seen and result.get('bugcheck',['?'])[0]=='0x0' else 'STOP_B4_REPRODUCED' if result.get('bugcheck',['?'])[0]=='0xb4' else 'OTHER_FAILURE_OR_TIMEOUT'
    (case/'result.json').write_text(json.dumps(dict(verdict=verdict,plan=plan,boot=result),indent=2));print('BISECTION',label,verdict,flush=True)
if __name__=='__main__':main(sys.argv[1],sys.argv[2:])
