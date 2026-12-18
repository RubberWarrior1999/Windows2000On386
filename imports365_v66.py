"""Source-specific DLL imports versus exact protected host images."""
from v66_common import *
import arithmetic365_v66 as A
from prepare_movzx_windows_v47 import FAT16

def main():
    pe=A.D.pefile.PE(str(A.SOURCE));fs=FAT16(MASTER);rows=[]
    imports={x.dll.decode():[i.name.decode() if i.name else '#'+str(i.ordinal) for i in x.imports] for x in pe.DIRECTORY_ENTRY_IMPORT}
    try:
        for dll,names in imports.items():
            raw=fs.content('/WINNT.1/SYSTEM32/'+dll.upper());q=A.D.pefile.PE(data=raw);exports={e.name.decode() for e in q.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
            rows.append(dict(DLL=dll,source_sha256=hashlib.sha256(raw).hexdigest(),missing=[n for n in names if n not in exports]))
    finally:fs.close()
    save('arithmetic/365-host-import-compatibility.json',dict(source_sha256=A.SOURCE_SHA,imports=imports,host_images=rows,scope='Static host import availability only; not a Windows load or Server2003 certificate'))
    print(rows,flush=True)

if __name__=='__main__':main()
