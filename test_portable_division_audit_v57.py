"""Permanent discovery regressions: real roots, version kills, PE/NE fixups."""
import json,struct,tempfile
from pathlib import Path
import portable_division_audit_v57 as audit
def pe(raw,relocated=False):
    out=bytearray(0x600);out[:2]=b'MZ';struct.pack_into('<I',out,60,0x80);out[0x80:0x84]=b'PE\0\0'
    struct.pack_into('<HHIIIHH',out,0x84,0x14c,2,0,0,0,224,0x102);opt=0x98
    struct.pack_into('<H',out,opt,0x10b)
    for off,value in [(4,512),(16,0x1000),(20,0x1000),(24,0x2000),(28,0x400000),(32,0x1000),(36,0x200),(56,0x3000),(60,0x200),(92,16)]:struct.pack_into('<I',out,opt+off,value)
    struct.pack_into('<H',out,opt+68,3)
    if relocated:struct.pack_into('<II',out,opt+96+5*8,0x2000,12);struct.pack_into('<IIHH',out,0x400,0x1000,12,0x3005,0)
    table=opt+224
    for n,(name,rva,offset,flags) in enumerate([(b'.text',0x1000,0x200,0x60000020),(b'.reloc',0x2000,0x400,0x42000040)]):
        start=table+n*40;out[start:start+len(name)]=name;struct.pack_into('<IIII',out,start+8,512,rva,512,offset);struct.pack_into('<I',out,start+36,flags)
    out[0x200:0x200+len(raw)]=raw;return out
def ne(raw,relocated=False):
    out=bytearray(0x400);out[:2]=b'MZ';struct.pack_into('<I',out,60,0x80);out[0x80:0x82]=b'NE';n=0x80
    for off,value in [(4,0x48),(6,7),(0x14,0),(0x16,1),(0x1c,1),(0x22,0x40),(0x32,4)]:struct.pack_into('<H',out,n+off,value)
    struct.pack_into('<4H',out,n+0x40,0x20,len(raw),0x100 if relocated else 0,len(raw));out[n+0x48:n+0x4f]=bytes.fromhex('01010100000000')
    out[0x200:0x200+len(raw)]=raw
    if relocated:
        at=0x200+len(raw);struct.pack_into('<HBBHHH',out,at,1,0,5,5,1,114)
    return out
def main(output):
    raw32=bytes.fromhex('8bc333d2b90a000000f7f18bf06bf60a8bfb2bfe03f2c3')
    raw16=bytes.fromhex('8bc333d2b90a00f7f18bf06bf60a8bfb2bfe03f2c3')
    rows=[];output=Path(output);output.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='div-v57-') as folder:
        folder=Path(folder)
        for name,blob,expected in [('PE32',pe(raw32),3),('NE16',ne(raw16),3),('PE32-HIGHLOW',pe(raw32,True),0),('NE16-import-fixup',ne(raw16,True),0)]:
            path=folder/(name+'.bin');path.write_bytes(blob);result=audit.run(path,output/(name+'.json'))
            assert len(result['candidates'])==expected,(name,result['counts'],result['candidates'])
            rows.append(dict(name=name,expected_candidates=expected,counts=result['counts'],status='PASS'))
        # A new MUL destroys the old implicit quotient/remainder register versions.
        clobbered=raw32[:11]+bytes.fromhex('f7e18bf06bf60ac3');path=folder/'implicit-clobber.bin';path.write_bytes(pe(clobbered));result=audit.run(path,output/'implicit-clobber.json')
        assert not any(r['family']=='product_by_divisor' for r in result['candidates'])
        rows.append(dict(name='implicit-MUL-kills-Q-R-versions',status='PASS'))
        chains=[('LEA-ADD-product',raw32[:11]+bytes.fromhex('8d348001f68bfb2bfe03f2c3'),3),
            ('IDIV-negative-divisor',bytes.fromhex('8bc399b9f6fffffff7f98bf06bf6f6f7dec3'),2)]
        for name,code,expected in chains:
            path=folder/(name+'.bin');path.write_bytes(pe(code));result=audit.run(path,output/(name+'.json'))
            assert len(result['candidates'])==expected,(name,result['candidates']);rows.append(dict(name=name,status='PASS'))
    report=dict(status='PASS',cases=rows,all_outputs_discovery_only=True,production_approved=0)
    (output/'tests.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8');print('PORTABLE AUDITOR REGRESSIONS PASS',len(rows),flush=True)
if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser();parser.add_argument('--output',type=Path,required=True);args=parser.parse_args();main(args.output)
