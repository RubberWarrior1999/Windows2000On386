"""Apply only the eight tested encoding refinements to a preserved v41 ISO."""
import json,shutil,inspect
from pathlib import Path
import direct_386_backend as d
import build_direct_iso_v31 as media
R=d.R;O=R/'installer-v42';WORK=O/'media'

def main():
    m=json.loads((O/'encodings.json').read_text());assert m['status']=='OFFLINE_TESTED';assert not WORK.exists()
    source=json.loads((R/'reports/iteration41-iso.json').read_text());mapping={};names=set()
    for row in m['modules']:
        named=O/'media-payloads'/row['source_sha256'][:16];named.mkdir(parents=True);dest=named/row['module'];shutil.copyfile(row['path'],dest)
        assert d.sha(dest.read_bytes())==row['sha256'];mapping[row['source_sha256']]=dest;names.add(row['module'])
    media.SOURCE=Path(source['iso']);media.SOURCE_SHA=source['sha256'];media.TARGET=R.parent/'Windows 2000 - 386 installer v42 experimental.iso';media.OUT=O;media.WORK=WORK
    assert not media.TARGET.exists();assert shutil.disk_usage(O).free>3*media.SOURCE.stat().st_size
    media.desired=lambda:(mapping,names);media.prepare()
    stage=inspect.getsource(media.stage)
    old="assert all(n in replacements for n in ('/I386/NTOSKRNL.EX_','/I386/NTKRNLMP.EX_','/I386/SP4.CAB'))"
    assert stage.count(old)==1
    stage=stage.replace(old,"assert all(n in replacements for n in ('/I386/KERNEL32.DL_','/I386/IMM32.DL_','/I386/WINHTTP.DL_','/I386/SP4.CAB'))")
    exec(stage,media.__dict__);media.stage()
    assemble=inspect.getsource(media.assemble)
    assemble=assemble.replace("('iteration31-advanced-tests.json','iteration31-regression-tests.json')","('encodings-v42/tests.json','encodings-v42/generator-tests.json')")
    assemble=assemble.replace('reports/iteration31-iso.json','reports/iteration42-iso.json')
    exec(assemble,media.__dict__)
    # A generator test failure must stop publication of this new artifact.
    assert json.loads((R/'reports/encodings-v42/generator-tests.json').read_text())['status']=='PASS'
    media.assemble()
    out=R/'reports/iteration42-iso.json';report=json.loads(out.read_text());report.update(iteration=42,source_iteration=41,encoding_sites=m['sites'],NOPs_eliminated=m['NOPs_eliminated'],bytes_reused=m['bytes_reused'],
        new_helpers_reintegrated=0,trampolines_eliminated=0,kernel_and_NTDLL_unchanged=True,all_previous_native_routes_retained=True,
        CPU_selection=m['CPU_selection'],slow_CALL_prefix_not_applied=True,whole_Windows_performance_measured=False)
    report['payloads']=[dict(module=x['module'],sha256=x['sha256'],source_sha256=x['source_sha256'],path=x['path']) for x in m['modules']]
    out.write_text(json.dumps(report,indent=2)+'\n');print('ISO42 verified',report['sha256'],flush=True)

if __name__=='__main__':main()
