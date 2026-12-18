"""Liveness classification of every XADD candidate in all preserved images.

Only the exact validated execution catalog authorizes emitted code. Liveness
alone does not turn executable-section data into a validated instruction.
"""
import json,collections
from pathlib import Path
import direct_386_backend as d
import dead_xadd_analysis as dead

def main():
    inventory=json.loads((d.R/'reports/driver-audit-20261010T0940/inventory.json').read_text())['modules']
    rows=[];fan=[];counts=collections.Counter()
    for n,mod in enumerate(inventory):
        raw=Path(mod['binary']).read_bytes();assert d.sha(raw)==mod['sha256']
        candidates=[x for x in mod['sites'] if x['op']=='xadd'];p=d.pefile.PE(data=raw,fast_load=True)
        p.parse_data_directories(directories=[1,5,0]);proofs=[]
        for x in candidates:
            y=dict(x);first=next(d.MD.disasm(p.get_data(x['rva'],15),x['rva']),None)
            if first is None or first.bytes.hex()!=x['bytes']:
                proof=dict(proved=False,reasons=['Candidate bytes / instruction boundary mismatch'])
            else:
                try:
                    args=[dead.b.operand(first,o) for o in first.operands]
                    if len(args)!=2 or args[0]['kind']!='mem' or args[0]['width']!=4 or args[1]['kind']!='reg' or args[1]['width']!=4:raise ValueError('Not a 32-bit memory XADD')
                    y.update(source_register=args[1]['family'],memory=args[0],size=first.size)
                    proof=dead.analyze(p,y)
                except ValueError as ex:proof=dict(proved=False,reasons=[str(ex)])
            reached='reached' in x.get('evidence',[])
            counts['xadd_candidates']+=1;counts['proved_dead_output']+=int(proof['proved'])
            proofs.append(dict(rva=x['rva'],bytes=x['bytes'],evidence=x['evidence'],liveness=proof,
                               placement_authorized=False,reason='Emission requires validated module identity and control-flow catalog, then a detour placement proof'))
        for imp in getattr(p,'DIRECTORY_ENTRY_IMPORT',[]):
            names=[x.name.decode() for x in imp.imports if x.name in (b'RtlUlongByteSwap',b'RtlUlonglongByteSwap')]
            if names:fan.append(dict(module=mod['name'],sha256=mod['sha256'],dll=imp.dll.decode(),exports=names))
        if candidates:rows.append(dict(module=mod['name'],sha256=mod['sha256'],kernel_mode=mod['native_subsystem'] and not mod['name'].endswith('.exe'),sites=proofs))
        if n%100==0:print('audited',n,'/',len(inventory),dict(counts),flush=True)
    report=dict(status='PASS',images_hash_verified=len(inventory),counts=dict(counts),modules=rows,
                shared_bswap_static_importers=fan,frequency_measured=False,
                policy='XADD liveness and code validity are separate proofs; unvalidated candidates remain excluded')
    (d.R/'reports/iteration30-all-image-xadd-audit.json').write_text(json.dumps(report,indent=2)+'\n');print(dict(counts),flush=True)

if __name__=='__main__':main()
