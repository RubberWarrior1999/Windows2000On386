"""Bind the six-byte candidate to actual exports of the pinned installed image."""
import hashlib,json
from v67_common import *
from recover_windows_v57x import FAT16
from portable_arithmetic_proofs_v56 import dependency

def main():
    fs=FAT16(BASE/'disk.img')
    try:raw=fs.content('/WINNT.1/SYSTEM32/CRYPT32.DLL')
    finally:fs.close()
    digest=hashlib.sha256(raw).hexdigest();assert digest=='a2c3201f1d6a04ef3e7ad39935c236d84fdd0e27b3aa71fa68224efdd6e1c6e8';pe=dependency('pefile').PE(data=raw);cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True;names=['CertDuplicateStore','CertCloseStore','CertDuplicateCertificateContext','CertCreateCertificateContext','CertOpenStore'];exports={e.name.decode():e.address for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name};rows={n:dict(RVA=exports[n],instructions=[dict(RVA=i.address,bytes=i.bytes.hex(),assembly=f'{i.mnemonic} {i.op_str}') for i in md.disasm(pe.get_data(exports[n],160),exports[n])]) for n in names};near=[dict(name=e.name.decode(),RVA=e.address) for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name and 0xd500<=e.address<0xd600];body=[dict(RVA=i.address,bytes=i.bytes.hex(),assembly=f'{i.mnemonic} {i.op_str}') for i in md.disasm(pe.get_data(0xd55c,70),0xd55c)];result=dict(source_disk=str(BASE/'disk.img'),source_component='/WINNT.1/SYSTEM32/CRYPT32.DLL',SHA256=digest,public=rows,nearby_exports=near,candidate_body=body,window=pe.get_data(0xd56a,6).hex());assert result['window']=='8d460c50ffd7';(OUT/'crypto-static-binding.json').write_text(json.dumps(result,indent=2));print(json.dumps(dict(nearby_exports=near,public={n:hex(exports[n]) for n in names},candidate_body=body)),flush=True)

if __name__=='__main__':main()
