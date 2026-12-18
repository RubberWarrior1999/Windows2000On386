"""Stage exact hash-selected payloads; publication is blocked on guest PASS."""
import inspect
import json
from pathlib import Path
import direct_386_backend as d
import build_direct_iso_v31 as media
R=d.R;O=R/'installer-v47'


def configure():
    parent=json.loads((R/'reports/iteration43-iso.json').read_text())
    mov=json.loads((O/'movzx.json').read_text())
    policy=json.loads((R/'installer-v44/exchange-policy.json').read_text())
    mapping={mov['original_sha256']:Path(mov['path'])}
    for row in policy['modules']:mapping[row['source_sha256']]=Path(row['path'])
    for path in mapping.values():assert path.is_file()
    media.SOURCE=Path(parent['iso']);media.SOURCE_SHA=parent['sha256'];media.OUT=O;media.WORK=O/'media'
    media.TARGET=R.parent/'Windows 2000 - 386 installer v47 MOVZX CPU gated experimental.iso'
    media.desired=lambda:(mapping,{'msvcrt.dll','kernel32.dll'})
    return parent,mov,policy


def prepare():
    configure();media.prepare()


def stage():
    configure();source=inspect.getsource(media.stage)
    old="assert all(n in replacements for n in ('/I386/NTOSKRNL.EX_','/I386/NTKRNLMP.EX_','/I386/SP4.CAB'))"
    assert source.count(old)==1
    source=source.replace(old,"assert all(n in replacements for n in ('/I386/WIN9XUPG/MSVCRT.DLL','/I386/KERNEL32.DL_','/I386/UNIPROC/KERNEL32.DL_','/I386/SP4.CAB'))")
    exec(compile(source,'v47-exact-media-stage','exec'),media.__dict__);media.stage()


def assemble():
    parent,mov,policy=configure()
    # Neither missing nor timed-out guest evidence can pass this final gate.
    for name in ['admission.json','exceptions/tests.json','selector-tests.json','windows-tests.json']:
        path=R/'reports/movzx-v47'/name
        assert path.exists() and json.loads(path.read_text())['status']=='PASS',('Required gate not passed',str(path))
    source=inspect.getsource(media.assemble)
    source=source.replace("('iteration31-advanced-tests.json','iteration31-regression-tests.json')","('movzx-v47/selector-tests.json','movzx-v47/windows-tests.json')")
    source=source.replace('reports/iteration31-iso.json','reports/iteration47-iso.json')
    exec(compile(source,'v47-verified-media-assembly','exec'),media.__dict__);media.assemble()
    path=R/'reports/iteration47-iso.json';r=json.loads(path.read_text())
    r.update(iteration=47,source_iteration=43,MOVZX_sites=1,original_proposals=[6,7],
             selection=mov['selection'],hot_path_CPU_checks=0,original_instructions_on_disk=True,
             native_486_and_higher_route_preserved=True,rejected_generic_XCHG_disabled=True,
             windows_validation='PASS on disposable guests, as recorded in reports/movzx-v47/windows-tests.json',
             all_previous_ISOs_preserved=True)
    path.write_text(json.dumps(r,indent=2)+'\n')
    Path(str(media.TARGET)+'.sha256').write_text(r['sha256']+'  '+media.TARGET.name+'\n')


if __name__=='__main__':
    import sys
    {'prepare':prepare,'stage':stage,'assemble':assemble}[sys.argv[1]]()
