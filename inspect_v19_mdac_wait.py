"""Read-only v19 process times, waits, loader modules, and MDAC logs."""
from pathlib import Path
import sys, json, struct, hashlib, re, datetime
R=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'xp486-cpuid/tools/python'),str(R.parent/'nt4-386-audit')]
import pefile, capstone
from inspect_installed_boot import FAT16
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
kernel=pefile.PE(str(R/'installer-v19/ntoskrnl.exe'))
assert hashlib.sha256((R/'installer-v19/ntoskrnl.exe').read_bytes()).hexdigest()=='b4be2f47568ae153e26ccdea08fe2c12996757f3c9ed1879394894f4b3c13a9d'
ex={e.name.decode():0x80400000+e.address for e in kernel.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
def inspect(label, detailed=False):
    out=R/'reports'/label;ram=(out/'guest-ram.bin').read_bytes()
    cap=json.loads((out/'capture.json').read_text());rt=json.loads((out/'runtime-v19.json').read_text())
    assert cap['pid']==7880 and rt['v19_resident_shim_verified']
    def read(v,n,pd=0x30000):
        result=b''
        while n:
            d=struct.unpack_from('<I',ram,pd+4*(v>>22))[0];assert d&1 and not d&128
            t=struct.unpack_from('<I',ram,(d&~4095)+4*((v>>12)&1023))[0];assert t&1 or (t&0xc01)==0x800
            k=min(n,4096-(v&4095));a=(t&~4095)+(v&4095);assert a+k<=len(ram)
            result+=ram[a:a+k];v+=k;n-=k
        return result
    def u(v,pd=0x30000):return int.from_bytes(read(v,4,pd),'little')
    rows=[]
    for p in rt['processes']:
        ep=int(p['eprocess'],16);pd=int(p['pd'],16)
        assert read(ep,1)==b'\x03' and read(ep+0x1fc,16).split(b'\0')[0].decode()==p['name']
        row={**p,'created':int.from_bytes(read(ep+0x88,8),'little'),'kernel_ticks':u(ep+0x38),'user_ticks':u(ep+0x3c)}
        if detailed and p['name'].lower() in ('mdac_typ.exe','setup.exe','dasetup.exe','cmd.exe','explorer.exe'):
            mods=[]
            try:
                peb=u(ep+0x1b0);ldr=u(peb+12,pd);head=ldr+12;node=u(head,pd);seen=set()
                while node!=head and node not in seen and len(seen)<200:
                    seen.add(node);n=int.from_bytes(read(node+0x2c,2,pd),'little');assert n<1000
                    mods.append({'name':read(u(node+0x30,pd),n,pd).decode('utf-16le'),'base':u(node+0x18,pd),'size':u(node+0x20,pd)})
                    node=u(node,pd)
            except (AssertionError,struct.error):pass
            row['modules']=mods
            head=ep+0x50;node=u(head);seen=set();threads=[]
            while node!=head and node not in seen and len(seen)<150:
                seen.add(node);th=node-0x1a4;assert read(th,1)==b'\x06' and u(th+0x44)==ep
                tr={'thread':hex(th),'state':read(th+0x2d,1)[0]}
                try:
                    wb=u(th+0x58)
                    if tr['state']==5 and wb:
                        obj=u(wb+12);tr.update(wait_object=hex(obj),object_type=read(obj,1)[0],signal_state=u(obj+4))
                        target=next((x for x in rt['processes'] if int(x['eprocess'],16)==obj),None)
                        if target:tr['wait_process']=target['name']
                    end=u(th+0x18);ks=u(th+0x28)
                    if 0<end-ks<16384:
                        words=struct.unpack('<'+'I'*((end-ks)//4),read(ks,(end-ks)//4*4,pd))
                        tr['stack_tail']=[hex(x) for x in words[-40:]]
                except (AssertionError,struct.error):pass
                threads.append(tr);node=u(node)
            row['threads']=threads
            samples=[]
            for s in cap['samples']:
                pc=int(s['pc'],16);teb=int(s['fs_base'],16)
                if int(s['cs_selector'],16)!=0x1b:continue
                try:
                    if u(teb+0x18,pd)!=teb or u(teb+0x20,pd)!=p['pid']:continue
                    owner=next(({'name':m['name'],'rva':hex(pc-m['base'])} for m in mods if m['base']<=pc<m['base']+m['size']),None)
                    detail={'pc':hex(pc),'oldpc':s['oldpc'],'owner':owner,'teb':hex(teb)}
                    ebp=int(s['registers']['ebp'],16);frames=[]
                    for _ in range(12):
                        try:
                            nxt=u(ebp,pd);ret=u(ebp+4,pd);o=next(({'name':m['name'],'rva':hex(ret-m['base'])} for m in mods if m['base']<=ret<m['base']+m['size']),None)
                            frames.append({'ebp':hex(ebp),'return':hex(ret),'owner':o})
                            if nxt<=ebp or nxt-ebp>65536:break
                            ebp=nxt
                        except (AssertionError,struct.error):break
                    detail['frames']=frames;samples.append(detail)
                except (AssertionError,struct.error):pass
            row['user_samples']=samples
        rows.append(row)
    ticks=read(ex['KeTickCount'],12);low,hi1,hi2=struct.unpack('<III',ticks);assert hi1==hi2
    return {'utc':cap['utc'],'label':label,'guest_ticks':low+(hi1<<32),'processes':rows,'bugcheck':rt['bugcheck']}
a=inspect(sys.argv[1]);b=inspect(sys.argv[2],True)
old={(p['pid'],p['eprocess'],p['created']):p for p in a['processes']}
dt=b['guest_ticks']-a['guest_ticks'];assert dt>0
for p in b['processes']:
    prev=old.get((p['pid'],p['eprocess'],p['created']))
    if prev:
        d=sum((p[k]-prev[k])&0xffffffff for k in ('kernel_ticks','user_ticks'))
        p.update(interval_ticks=d,interval_guest_cpu_percent=100*d/dt)
report={'read_only':True,'live_nonatomic':True,'start':a['utc'],'end':b['utc'],'elapsed_guest_ticks':dt,'bugcheck':b['bugcheck'],'processes':sorted(b['processes'],key=lambda p:p.get('interval_ticks',0),reverse=True)}
fs=FAT16(R/'vm/windows2000-386-v19-sfc-control/windows2000-v19-sfc-control-2gb.img')
logs={}
try:
    for name,e in fs.files.items():
        if name.endswith(('.LOG','.OUT')) and e['size']<20_000_000 and '/CONFIG/' not in name and '/REPAIR/' not in name and '/DTCLOG/' not in name and '/DOCUME' not in name:
            data=fs.content(name);s=data.decode('utf-16' if data.startswith(b'\xff\xfe') else 'cp1252',errors='replace')
            s=re.sub(r'(?i)\b[A-Z0-9]{5}(?:-[A-Z0-9]{5}){4}\b','[REDACTED]',s)
            s=re.sub(r'(?im)^.*(?:ProductKey|Product Key|ProductID|Product ID).*$','[REDACTED]',s)
            logs[name]={'size':len(data),'sha256':hashlib.sha256(data).hexdigest(),'tail':s.splitlines()[-35:]}
finally:fs.close()
report['logs']=logs
report['time_offset_evidence']={'exact_kernel_sha256':'b4be2f47568ae153e26ccdea08fe2c12996757f3c9ed1879394894f4b3c13a9d','query_process_code':[f'{i.address:08x}: {i.mnemonic} {i.op_str}' for i in md.disasm(kernel.get_data(ex['NtQueryInformationProcess']-0x80400000,0x900),ex['NtQueryInformationProcess']) if '+ 0x38]' in i.op_str or '+ 0x3c]' in i.op_str]}
out=R/'reports'/sys.argv[2]/'mdac-wait.json';out.write_text(json.dumps(report,indent=2),encoding='utf-8')
print(json.dumps({'report':str(out),'ranking':[{k:p.get(k) for k in ('name','pid','interval_guest_cpu_percent')} for p in report['processes']],'log_paths':list(logs)},indent=2))
