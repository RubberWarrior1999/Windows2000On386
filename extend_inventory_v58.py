"""Add the previously omitted Win9x project in its own source namespace."""
import hashlib,json,struct,subprocess
from pathlib import Path
from investigate_boot_v58 import OUT
from recover_windows_v57x import R
def main():
    root=R.parent/'386-direct-kernel-lab';dest=OUT/'corpus/inventory.json';inventory=json.loads(dest.read_text());seen=set();rows=[];errors=[]
    result=subprocess.run(['rg','--files',str(root),'-g','*.exe','-g','*.dll','-g','*.sys','-g','*.drv','-g','*.vxd','-g','*.386','-g','*.EXE','-g','*.DLL','-g','*.SYS','-g','*.DRV','-g','*.VXD'],capture_output=True,text=True,creationflags=0x08000000);assert result.returncode in [0,1]
    for name in result.stdout.splitlines():
        p=Path(name)
        try:
            with p.open('rb') as f:
                h=f.read(64)
                if len(h)<64 or h[:2]!=b'MZ':continue
                f.seek(struct.unpack_from('<I',h,60)[0]);kind=f.read(4)
                form='PE' if kind==b'PE\0\0' else kind[:2].decode('ascii',errors='replace')
                if form not in ['PE','NE','LE','LX','W3']:continue
                f.seek(0);sha=hashlib.file_digest(f,'sha256').hexdigest()
            if sha in seen:continue
            seen.add(sha);rows.append(dict(path=str(p),sha256=sha,format=form,projects=['386-direct-kernel-lab'],priority=100 if p.name.lower() in ['dibeng.dll','kernel32.dll','gdi.exe','gdi32.dll','user.exe'] else 0))
        except (OSError,ValueError,struct.error) as e:errors.append(dict(path=name,error=str(e)))
    original=len(inventory['images']);inventory['images']+=rows;inventory['v58_additive_roots']=['386-direct-kernel-lab'];temp=dest.with_suffix('.tmp');temp.write_text(json.dumps(inventory));temp.replace(dest)
    (dest.parent/'inventory-extension.json').write_text(json.dumps(dict(status='ADDITIVE_PROJECT_NAMESPACE',old_images=original,added_unique_images=len(rows),root=str(root),errors=errors,source_binaries_modified=False,foreign_costs_or_certificates_imported=False),indent=2));print('INVENTORY EXTENSION',len(rows),'errors',len(errors))
if __name__=='__main__':main()
