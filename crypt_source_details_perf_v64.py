import json
from perf_storage_v59 import R
from portable_arithmetic_proofs_v56 import dependency

def main():
    p=dependency('pefile');c=dependency('capstone');d=c.Cs(c.CS_ARCH_X86,c.CS_MODE_32)
    for name,sites in [('kernel32.dll',[(0xb5c0,40)]),('crypt32.dll',[(0x13577,70),(0xff14,30),(0x16f77,90),(0x22490,85)])]:
        pe=p.PE(str(R/'reports/performance-v64/callers'/name))
        print(name,'exports',[(s.name.decode() if s.name else s.ordinal,hex(s.address)) for s in pe.DIRECTORY_ENTRY_EXPORT.symbols if 0xd550<=s.address<0xd590 or 0xff00<=s.address<0xff30])
        for at,size in sites:print(hex(at),[(hex(i.address),i.bytes.hex(),i.mnemonic+' '+i.op_str) for i in d.disasm(pe.get_data(at,size),at)])
    rows=json.loads((R/'reports/performance-v64/callers/result.json').read_text())['rows'];print('kinds',sorted(set(r['kind'] for r in rows)))

if __name__=='__main__':main()
