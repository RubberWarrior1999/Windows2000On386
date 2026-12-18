"""Read-only loader preflight on the stopped disposable Windows image."""
from pathlib import Path
from dxt_windows_frequency_v61 import LAB,FAT16,sha,put,d

def main():
    fs=FAT16(LAB/'vm-protected-v58/disk.img');rows=[]
    try:
        probes=[p for p in fs.files if p.endswith('/B43PROBE.EXE')]
        roots=['/WINNT.1/SYSTEM32/','/WINNT/SYSTEM32/']
        for path in probes:
            raw=fs.content(path);pe=d.pefile.PE(data=raw);imports=[]
            for dll in pe.DIRECTORY_ENTRY_IMPORT:
                name=dll.dll.decode().upper();source=next((r+name for r in roots if r+name in fs.files),None)
                exports={};forwarded={}
                if source:
                    other=d.pefile.PE(data=fs.content(source))
                    for e in getattr(other,'DIRECTORY_ENTRY_EXPORT').symbols:
                        if e.name:exports[e.name.decode()]=e.address
                        exports[e.ordinal]=e.address
                        if e.forwarder:forwarded[e.name.decode() if e.name else e.ordinal]=e.forwarder.decode()
                wanted=[i.name.decode() if i.name else i.ordinal for i in dll.imports]
                imports.append(dict(dll=name,source=source,wanted=wanted,missing=[n for n in wanted if n not in exports],forwarded=forwarded))
            rows.append(dict(path=path,sha256=sha(raw),expected_sha256=sha((LAB/'B43PROBE.EXE').read_bytes()),imports=imports,subsystem=pe.OPTIONAL_HEADER.Subsystem,subsystem_version=[pe.OPTIONAL_HEADER.MajorSubsystemVersion,pe.OPTIONAL_HEADER.MinorSubsystemVersion]))
        from inspect_setup_registry import Hive
        hive=Hive(fs.content('/WINNT.1/SYSTEM32/CONFIG/SOFTWARE'));settings={}
        for key in ['Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders','Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders','Microsoft\\Windows NT\\CurrentVersion\\Winlogon']:
            try:settings[key]={name:value for name,value in hive.values(hive.key(key)).items() if name.lower() in ['common startup','startup','shell','userinit','autoAdminLogon'.lower()]}
            except (KeyError,ValueError) as e:settings[key]=str(e)
        out=dict(probes=rows,startup_settings=settings,guest_logs=[p for p in fs.files if p.endswith('.TXT') and ('DXT' in p or 'MM62' in p)],scope='Offline imports and installed bytes; does not claim loader execution')
        put('DXTMSFT/windows-frequency/loader-diagnosis-v62.json',out)
        print([(r['path'],r['sha256']==r['expected_sha256'],[(i['dll'],i['missing']) for i in r['imports']]) for r in rows],flush=True)
        print(settings,flush=True)
    finally:fs.close()

if __name__=='__main__':main()
