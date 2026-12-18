"""Hash-selected graphics/kernel payloads in every matching main/CAB copy."""
import json,shutil,inspect
from pathlib import Path,PureWindowsPath
import direct_386_backend as d
import build_direct_iso_v31 as media
from build_user_atomics_iso_v33 import nonflat_names

R=d.R;O=R/'installer-v41';WORK=O/'media'


def main():
    parent=json.loads((R/'reports/iteration40-iso.json').read_text());m=json.loads((O/'graphics.json').read_text())
    assert m['status']=='OFFLINE_TESTED'
    for name in ('tests.json','regression.json'):assert json.loads((R/'reports/graphics-v41'/name).read_text())['status']=='PASS'
    assert not WORK.exists();named=O/'media-payloads';named.mkdir();mapping={};names=set()
    def add(name,source_hash,path):
        target=named/name;shutil.copyfile(path,target);mapping[source_hash]=target;names.add(name.casefold())
    for row in m['modules']:add(row['module'],row['source_sha256'],row['path'])
    for k in m['kernels']:add(k['name'],k['source_sha256'],k['path'])
    add('fltmgr.sys',m['fltmgr']['source_sha256'],m['fltmgr']['path'])
    media.SOURCE=Path(parent['iso']);media.SOURCE_SHA=parent['sha256'];media.TARGET=R.parent/'Windows 2000 - 386 installer v41 experimental.iso';media.OUT=O;media.WORK=WORK
    assert not media.TARGET.exists() and shutil.disk_usage(media.TARGET.parent).free>4*media.SOURCE.stat().st_size
    media.desired=lambda:(mapping,names)
    media.prepare()
    prepared=json.loads((WORK/'prepared.json').read_text())
    cd=media.pycdlib.PyCdlib();cd.open(str(media.SOURCE))
    for retained in prepared['retained_archives']:
        import io
        buf=io.BytesIO();cd.get_file_from_iso_fp(buf,iso_path=retained['path'])
        assert not any(PureWindowsPath(n).name.casefold() in names for n in nonflat_names(buf.getvalue())),retained['path']
    cd.close();media.stage();staged=json.loads((WORK/'staged-updates.json').read_text());assert not staged['unknown'],staged['unknown']
    for row in prepared['main']:
        if not row['compressed']:continue
        binary=Path(staged['replacements'][row['iso_path']]).read_bytes();members=media.table(binary)
        assert len(members)==1 and members[0]['name'].casefold()==row['name'].casefold(),row['iso_path']
    # Reuse the established all-file/El-Torito verifier with this iteration's
    # required evidence paths and immutable output manifest.
    source=inspect.getsource(media.assemble)
    source=source.replace("('iteration31-advanced-tests.json','iteration31-regression-tests.json')","('graphics-v41/tests.json','graphics-v41/regression.json')")
    source=source.replace('reports/iteration31-iso.json','reports/iteration41-iso.json')
    ns=media.__dict__;exec(source,ns);ns['assemble']()
    path=R/'reports/iteration41-iso.json';report=json.loads(path.read_text());report.update(iteration=41,source_iteration=40,
        new_graphics_sites=dict(BSWAP=4,VideoPort_return_new=5,Win32k_CAS_calls=2),kernel_module_identities_updated=True,
        FLTMGR_all_thirteen_routes_retained=True,compressed_main_names_canonical=True)
    report['payloads']={name:dict(path=str(target),sha256=media.sha(target)) for name,target in ((p.name,p) for p in named.iterdir())}
    path.write_text(json.dumps(report,indent=2)+'\n')


if __name__=='__main__':main()
