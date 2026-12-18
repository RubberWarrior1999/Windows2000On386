"""Read-only installed mouse integration and serial enumeration audit."""
from pathlib import Path
from datetime import datetime,timezone
import sys,json,hashlib,re
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'nt4-386-audit'))
from inspect_installed_boot import FAT16
from inspect_setup_registry import Hive
OUT=R/'reports/v25-remaining-mice-20261014'
OUT.mkdir(exist_ok=True)
fs=FAT16(R/'vm/windows2000-386-v24/windows2000-v24-2gb.img')
try:
    raw=fs.content('/WINNT.1/SYSTEM32/CONFIG/SYSTEM');h=Hive(raw)
    def tree(path,depth=3):
        try:off=h.key(path)
        except (KeyError,StopIteration):return None
        def node(off,depth):
            allowed={'Start','Type','ImagePath','Group','ErrorControl','Tag','Service','HardwareID','CompatibleIDs','ClassGUID','ConfigFlags','Problem','UpperFilters','LowerFilters','PortName','Attributes','ConnectMultiplePorts','MaximumPortsServiced'}
            out={'values':{k:v['value'] for k,v in h.values(off).items() if k in allowed}}
            at=h.cell(off)
            if depth and h.u32(at+0x14):out['children']={h.name(c):node(c,depth-1) for c in h.index(h.u32(at+0x1c))}
            return out
        return node(off,depth)
    out={'utc':datetime.now(timezone.utc).isoformat(),'read_only':True,'live_disk_not_atomic':True,
         'system_sha256':hashlib.sha256(raw).hexdigest(),'drivers':{},'services':{},'enum':{},'log_evidence':[]}
    for name in ('BUSMOUSE.SYS','INPORT.SYS','SERMOUSE.SYS','SERENUM.SYS','SERIAL.SYS','I8042PRT.SYS','MOUCLASS.SYS'):
        p='/WINNT.1/SYSTEM32/DRIVERS/'+name
        out['drivers'][name]={'installed':p in fs.files}
        if p in fs.files:
            b=fs.content(p);out['drivers'][name].update(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
    for name in ('busmouse','inport','sermouse','serenum','serial','i8042prt','mouclass'):
        out['services'][name]=tree('ControlSet001\\Services\\'+name)
    for path in (r'Enum\SERENUM',r'Enum\Root\*PNP0501',r'Enum\Root\*PNP0F00',r'Enum\Root\*PNP0F01',r'Enum\Root\*PNP0F02',r'Enum\Root\*PNP0F08',r'Enum\Root\*PNP0F11',r'Enum\Root\*PNP0F15',r'Control\Class\{4D36E978-E325-11CE-BFC1-08002BE10318}'):
        out['enum'][path]=tree('ControlSet001\\'+path)
    out['critical_devices']={name:tree('ControlSet001\\Control\\CriticalDeviceDatabase\\'+name)
                             for name in ('*pnp0f01','serial_mouse','*pnp0f08','*pnp0f00','*pnp0f11')}
    inf=fs.content('/WINNT.1/INF/MSMOUSE.INF').decode('cp1252','replace')
    out['bus_inf_sections_commented']=all('; '+s in inf for s in ('[Bus_Inst]','[Bus_Inst.Services]','[busmouse_Service_Inst]'))
    setup=fs.content('/WINNT.1/SETUPAPI.LOG').decode('cp1252','replace')
    lines=setup.splitlines()
    for i,line in enumerate(lines):
        if re.search(r'(?i)busmouse|inport|sermouse|serenum|pnp0f0[018]|pnp0f1[15]',line):
            evidence='\n'.join(lines[max(0,i-2):i+4])
            evidence=re.sub(r'(?i)[A-Z0-9]{5}(?:-[A-Z0-9]{5}){4}','[REDACTED-KEY]',evidence)
            evidence=re.sub(r'\b\d{5}-[A-Z0-9]{3}-\d{7}-\d{5}\b','[REDACTED-PRODUCT]',evidence)
            out['log_evidence'].append(evidence)
    out['log_evidence']=out['log_evidence'][-20:]
finally:fs.close()
(OUT/'installed-audit.json').write_text(json.dumps(out,indent=2)+'\n')
print(json.dumps({k:out[k] for k in ('critical_devices','bus_inf_sections_commented')},indent=2))
