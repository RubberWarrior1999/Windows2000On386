"""Source-bound binary leads; byte xrefs are not executable-code certificates."""
import hashlib,json,struct
from portable_arithmetic_proofs_v56 import dependency
from recover_windows_v57x import R,O

def main():
    raw=(O/'kernel-source.exe').read_bytes();p=dependency('pefile').PE(data=raw)
    cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);rows=[]
    for name in [b'win32k',b'dxapi',b'coverage',b'irt']:
        pos=0
        while True:
            at=raw.lower().find(name+b'\0',pos)
            if at<0:break
            pos=at+1;rva=p.get_rva_from_offset(at);va=p.OPTIONAL_HEADER.ImageBase+rva
            pat=struct.pack('<I',va);refs=[];cursor=0
            while True:
                off=raw.find(pat,cursor)
                if off<0:break
                cursor=off+1
                try:ref=p.get_rva_from_offset(off)
                except Exception:continue
                refs.append(ref)
            rows.append(dict(string=name.decode(),RVA=rva,VA=va,raw_references=refs))
            print(name.decode(),hex(rva),[hex(a) for a in refs])
            for ref in refs:
                start=max(0,ref-50)
                for i in md.disasm(p.get_data(start,400),start):print(hex(i.address),bytes(i.bytes).hex(),i.mnemonic,i.op_str)
    (O/'GDI-loader-string-references.json').write_text(json.dumps(dict(source_sha256=hashlib.sha256(raw).hexdigest(),rows=rows,code_evidence='raw references; needs anchored decoding'),indent=2))

if __name__=='__main__':main()
