"""One repaired private VM; staged labels, absolute paths, bounded resources."""
import argparse,re,gzip
from v66_common import *
from prepare_movzx_windows_v47 import FAT16
VM=PRIVATE.parent
def main():
    p=argparse.ArgumentParser();p.add_argument('--tag',required=True);p.add_argument('--seconds',type=int,default=1500);p.add_argument('--post',type=int,default=900);a=p.parse_args();assert a.tag.replace('-','').isalnum();storage(extra=64<<20,large=True)
    config=(VM/'86box.cfg').read_text(encoding='utf-8-sig');config=re.sub(r'^hdd_01_fn\s*=.*$',lambda m:'hdd_01_fn = '+PRIVATE.as_posix(),config,flags=re.M);assert '.iso' not in config.lower();(VM/'86box.cfg').write_text(config,encoding='utf-8')
    case=O/'Windows'/a.tag;case.mkdir(parents=True,exist_ok=False)
    save('Windows/'+a.tag+'/input.json',dict(config=config,private_disk=str(PRIVATE),private_repair='boot/private-repair.json',master_attached=False,decision='Does valid isolated SYSTEM hive restore boot and complete source-bound COM workload?'))
    from boot_profiles_v58 import run
    run(case,VM,'v66-'+a.tag,a.seconds,a.post)
    fs=FAT16(PRIVATE)
    try:
        logs={name:fs.content(name) for name in ['/DXT65.TXT','/DOCUME~1/ALLUSE~1.1/DOCUME~1/DRWATSON/DRWTSN32.LOG'] if name in fs.files}
    finally:fs.close()
    for name,raw in logs.items():
        short=name.rsplit('/',1)[-1];dest=case/(short+'.gz')
        with gzip.open(dest,'xb') as f:f.write(raw)
        with gzip.open(dest,'rb') as f:assert f.read()==raw
    log=logs.get('/DXT65.TXT',b'').decode('ascii',errors='backslashreplace');save('Windows/'+a.tag+'/guest-log.json',dict(log=log,COMPLETE='\r\nCOMPLETE\r\n' in log,BINDING_PASS='BINDING_PASS' in log,raw_sha256=hashlib.sha256(logs.get('/DXT65.TXT',b'')).hexdigest()))
    decision('boot','partial',[str(case/'result.json'),'boot/private-repair.json'],next_action='Compare post-run hive/FAT and reboot the same repaired copy')
    print('Run finished; COMPLETE', '\r\nCOMPLETE\r\n' in log,flush=True)
if __name__=='__main__':main()
