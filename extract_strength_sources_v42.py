"""Extract the exact priority images from preserved v41 media, read-only."""
import json,io
from pathlib import Path
import direct_386_backend as d
import build_direct_iso_v31 as media

R=d.R;O=R/'reports/strength-v42';NAMES=('win32k.sys','vga.dll','vga.sys','videoprt.sys','gdi32.dll','user32.dll','ntdll.dll','ntoskrnl.exe','ntkrnlmp.exe','msvcrt.dll')


def main():
    O.mkdir(exist_ok=True);dest=O/'sources-exact';dest.mkdir(exist_ok=True)
    parent=json.loads((R/'reports/iteration41-iso.json').read_text());assert media.sha(parent['iso'])==parent['sha256']
    cd=media.pycdlib.PyCdlib();cd.open(parent['iso']);allfiles={n.casefold():(folder.rstrip('/')+'/'+n) for folder,dirs,files in cd.walk(iso_path='/I386') for n in files};rows=[]
    for name in NAMES:
        source=allfiles.get(name) or allfiles.get(name[:-1]+'_');assert source,name
        output=dest/name;compressed=source.endswith('_')
        with (dest/(name[:-1]+'_' if compressed else name)).open('wb') as f:cd.get_file_from_iso_fp(f,iso_path=source)
        if compressed:media.run(['C:/Windows/System32/expand.exe',str(dest/(name[:-1]+'_')),str(output)])
        raw=output.read_bytes();p=d.pefile.PE(data=raw)
        rows.append(dict(module=name,path=str(output),sha256=d.sha(raw),iso_path=source,base=p.OPTIONAL_HEADER.ImageBase,image_size=p.OPTIONAL_HEADER.SizeOfImage,
            checksum=p.OPTIONAL_HEADER.CheckSum,entry_rva=p.OPTIONAL_HEADER.AddressOfEntryPoint,subsystem=p.OPTIONAL_HEADER.Subsystem))
        print(name,len(raw),flush=True)
    cd.close();(O/'sources.json').write_text(json.dumps(dict(iso=parent['iso'],iso_sha256=parent['sha256'],modules=rows,source_preserved=True),indent=2)+'\n')


if __name__=='__main__':main()
