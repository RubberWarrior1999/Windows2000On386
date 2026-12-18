"""Run only newly created private Windows disks; collect guest's flushed log."""
import inspect
import json
import sys
import validate_boolean_candidates_v45 as v
from prepare_movzx_windows_v47 import ROOT,NT4,FAT16,digest
sys.path.insert(0,str(NT4))
import boot_86box_private_v14 as private


def main(name):
    plan=json.loads((ROOT/name/'plan.json').read_text());assert digest(plan['exe'])==plan['exe_sha256']
    assert v.Path(plan['disk']).resolve().is_relative_to(ROOT.resolve())
    assert v.Path(plan['disk']).resolve()!=v.Path(plan['source_disk']).resolve()
    def summary(data):
        fs=FAT16(v.Path(plan['disk']))
        try:log=fs.content('/B47LOG.TXT').decode('ascii',errors='replace') if '/B47LOG.TXT' in fs.files else ''
        finally:fs.close()
        screen=[]
        for line in range(25):
            text=data[0xb8000+line*160:0xb8000+(line+1)*160:2].decode('cp437',errors='replace').rstrip('\0 ')
            if text.strip('\0 '):screen.append(text)
        status='PASS' if 'END WINDOWS2000 MOVZX V47 PASS' in log else 'FAIL' if 'FAIL ' in log else 'RUNNING'
        return dict(bugcheck=['0x0'],processes=[],status=status,guest_log=log,screen_text=screen)
    private.ROOT=v.R
    source=inspect.getsource(private.main);needle="exe=ROOT/'emulator52/86Box.exe'"
    assert source.count(needle)==1
    source=source.replace(needle,'exe=Path('+repr(plan['exe'])+')')
    exec(compile(source,'v47-private-windows-launcher','exec'),private.__dict__)
    suffix='-'+sys.argv[2] if len(sys.argv)>2 else ''
    sys.argv=[sys.argv[0],'win2000-movzx-v47-windows-'+name+suffix,'900']
    private.main(vm_dir=ROOT/name,summary_fn=summary,stop_when=lambda r:r['status'] in ['PASS','FAIL'],cpu_label=name)
    assert digest(plan['source_disk'])==plan['source_sha256']
    assert digest(plan['source_boot'])==plan['source_boot_sha256']


if __name__=='__main__':main(sys.argv[1])
