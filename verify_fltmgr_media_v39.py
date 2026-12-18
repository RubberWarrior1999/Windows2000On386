"""Inventory the complete final ISO, including CABs outside I386."""
import io,json
from pathlib import Path,PureWindowsPath
import direct_386_backend as d
import build_direct_iso_v31 as media
from build_user_atomics_iso_v33 import nonflat_names,sha

R=d.R


def main():
    report=R/'reports/iteration39-iso.json';m=json.loads(report.read_text())
    assert m['status']=='PASS' and sha(m['iso'])==m['sha256']
    assert sha(m['source'])==m['source_sha256']
    cd=media.pycdlib.PyCdlib();cd.open(m['iso']);extra=[];checked=0
    for folder,dirs,files in cd.walk(iso_path='/'):
        if folder=='/I386' or folder.startswith('/I386/'):continue
        for name in files:
            path=folder.rstrip('/')+'/'+name;lower=name.lower()
            if lower in ('fltmgr.sys','fltmgr.sy_'):extra.append(path)
            if not lower.endswith('.cab'):continue
            buf=io.BytesIO();cd.get_file_from_iso_fp(buf,iso_path=path);binary=buf.getvalue()
            if binary[:4]!=b'MSCF':continue
            checked+=1
            try:names=[e['name'] for e in media.table(binary)]
            except (AssertionError,ValueError):names=nonflat_names(binary)
            if any(PureWindowsPath(n).name.lower()=='fltmgr.sys' for n in names):extra.append(path)
    cd.close();assert not extra,extra
    m['outside_i386_media_scan']=dict(extra_fltmgr_copies=[],additional_cabinets_checked=checked,all_iso_paths_walked=True)
    report.write_text(json.dumps(m,indent=2)+'\n')
    print('PASS complete ISO inventory;',checked,'additional CABs checked; source/target hashes verified',flush=True)


if __name__=='__main__':main()
