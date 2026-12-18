"""Read-only cross-project CMOS comparison; never import platform certificates."""
import hashlib,json
from investigate_boot_v58 import OUT
from recover_windows_v57x import R

def main():
    paths=[OUT/'windows/dx2-chs-extended/vm/nvr/4dps.nvr',R.parent/'nt4-386-audit/superopt-v40/windows/intel-dx2-66-selector-r3/vm/nvr/4dps.nvr',R.parent/'xp486-cpuid/vm/86box52-dx2-v3/nvr/4dps.nvr']
    data=[p.read_bytes() for p in paths];rows=[]
    for p,b in zip(paths,data):
        assert len(b)==len(data[0])
        diffs=[dict(offset=i,Windows2000=data[0][i],other=v,region='RTC' if i<0x10 else 'standard CMOS' if i<0x30 else 'extended CMOS') for i,v in enumerate(b) if v!=data[0][i]]
        rows.append(dict(path=str(p),SHA256=hashlib.sha256(b).hexdigest(),bytes=len(b),differences=diffs))
    result=dict(status='READ_ONLY_COMPARISON_NOT_A_BOOT_CERTIFICATE',rows=rows,settings_imported=False,limitations=['Different guests and disk geometry; no transfer of offsets, costs, or boot approval','Matching NVR bytes do not prove matching live PCI registers or Windows driver resources'])
    target=OUT/'storage/cross-project-CMOS.json';assert not target.exists();target.write_text(json.dumps(result,indent=2));print(json.dumps([dict(path=x['path'],extended_differences=[d['offset'] for d in x['differences'] if d['region']=='extended CMOS']) for x in rows]),flush=True)

if __name__=='__main__':main()
