"""Read-only boot diagnosis and provenance, separate from v57 evidence."""
import hashlib,json,struct
from pathlib import Path
from recover_windows_v57x import R,O,FAT16
from portable_arithmetic_proofs_v56 import dependency
OUT=R/'reports/performance-v58'

def main():
    OUT.mkdir(exist_ok=True)
    base=O/'native-functional-baseline';fs=FAT16(base/'disk.img');rows=[]
    try:
        for name,e in fs.files.items():
            if name.count('/')==1 or name in ['/WINNT.1/SYSTEM32/NTOSKRNL.EXE','/WINNT.1/SYSTEM32/HAL.DLL','/WINNT.1/SYSTEM32/CONFIG/SYSTEM','/WINNT.1/SYSTEM32/VGA.DLL']:
                clusters=fs.clusters(e['cluster']);offsets=[fs.dataat+(c-2)*fs.spc*fs.bps for c in clusters]
                raw=fs.content(name)
                rows.append(dict(path=name,bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),first_offset=min(offsets) if offsets else None,last_end=max(offsets)+fs.spc*fs.bps if offsets else None,text=raw.decode(errors='replace') if name.endswith('.INI') else None))
        disk_layout=dict(partition_offset=fs.base,data_offset=fs.dataat,cluster_bytes=fs.spc*fs.bps,files=rows)
    finally:fs.close()
    cap=dependency('capstone');records=[]
    for label in ['v57x-recovery-asus4','v57x-recovery-dx214','v57x-recovery-cpu2','v57x-recovery-nativegraphics13']:
        folder=R/'reports'/label;result=json.loads((folder/'result.json').read_text());ramfile=folder/'guest-ram.bin'
        row=dict(label=label,result=result)
        if ramfile.exists() and 'emulator_CPU' in result:
            cpu=result['emulator_CPU'];at=int(cpu['pc'],16)+int(cpu['cs_base'],16)
            with ramfile.open('rb') as f:f.seek(max(0,at-32));raw=f.read(112)
            row.update(linear_PC=hex(at),raw=raw.hex(),disassembly={str(bits):[f'{i.address:x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in cap.Cs(cap.CS_ARCH_X86,cap.CS_MODE_32 if bits==32 else cap.CS_MODE_16).disasm(raw,max(0,at-32))] for bits in [16,32]})
        records.append(row)
    report=dict(status='READ_ONLY_BOOT_EVIDENCE',disk_layout=disk_layout,prior_runs=records,CHS_504MiB_limit_hypothesis_only=True,reference_checkpoint=json.loads((base/'checkpoint.json').read_text()),v57_certificate_sha256=hashlib.sha256((O.parent/'recovery-verification.json').read_bytes()).hexdigest(),ISO_modified=False)
    (OUT/'boot-evidence.json').write_text(json.dumps(report,indent=2))
    print(json.dumps(dict(layout=disk_layout,PCs=[{k:v for k,v in r.items() if k!='result'} for r in records]),indent=2))

if __name__=='__main__':main()
