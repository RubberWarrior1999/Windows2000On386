"""Read the stopped private guest snapshot; never mutate guest or host memory."""
import hashlib,json,struct
from portable_arithmetic_proofs_v56 import dependency
from build_vga_engquery_v57x import OUT
from recover_windows_v57x import R

def main():
    manifest=json.loads((OUT/'manifest.json').read_text());report=R/'reports/v57x-vga-engquery-native';boot=json.loads((report/'result.json').read_text())
    assert boot.get('bugcheck',['?'])[0]=='0x0';ram=(report/'guest-ram.bin').read_bytes();cr3=int(boot['CR3'],16);code=bytes.fromhex(manifest['stub_hex']);hits=[];cursor=0
    while True:
        at=ram.find(code,cursor)
        if at<0:break
        cursor=at+1;state=at-32;values=list(struct.unpack_from('<4I',ram,state));hits.append(dict(physical_stub=at,physical_state=state,values=values))
    live=[h for h in hits if h['values']==[1,1,5,0]];assert live,('No executed query state',hits)
    u=lambda at:struct.unpack_from('<I',ram,at)[0]
    def translate(va):
        pd=u((cr3&0xfffff000)+(va>>22)*4);assert pd&1
        if pd&128:return (pd&0xffc00000)+(va&0x3fffff),pd,pd
        pt=u((pd&0xfffff000)+((va>>12)&1023)*4);assert pt&1
        return (pt&0xfffff000)+(va&4095),pd,pt
    def read(va,n):
        out=bytearray()
        while n:
            physical,_,_=translate(va);amount=min(n,4096-(va&4095));out.extend(ram[physical:physical+amount]);va+=amount;n-=amount
        return bytes(out)
    mappings=[]
    for hit in live:
        page=hit['physical_state']&0xfffff000;low=hit['physical_state']&4095
        for d in range(512,1024):
            pd=u((cr3&0xfffff000)+4*d)
            if not pd&1:continue
            if pd&128:
                candidates=[(d<<22)+(hit['physical_state']-(pd&0xffc00000))] if (pd&0xffc00000)<=hit['physical_state']<(pd&0xffc00000)+0x400000 else []
            else:
                candidates=[(d<<22)+(t<<12)+low for t in range(1024) if (u((pd&0xfffff000)+4*t)&0xfffff001)==(page|1)]
            for state_va in candidates:
                image_base=state_va-manifest['state_RVA']
                try:
                    assert read(image_base,2)==b'MZ';assert read(image_base+manifest['stub_RVA'],len(code))==code
                    header=read(image_base,4096);p=dependency('pefile').PE(data=header,fast_load=True)
                    expected=dependency('pefile').PE(str(OUT/'vga.dll'),fast_load=True)
                    assert p.OPTIONAL_HEADER.CheckSum==expected.OPTIONAL_HEADER.CheckSum
                    target=int.from_bytes(read(image_base+manifest['query_IAT_RVA'],4),'little');winbase=target-manifest['export']['RVA'];assert read(winbase,2)==b'MZ'
                    assert read(target,9).hex()=='558bec83ec388b4508'
                    _,pde,pte=translate(state_va);flags=read(image_base+0x15b00,13);assert flags==bytes(13)
                    mappings.append(dict(VGA_base=hex(image_base),state_VA=hex(state_va),values=hit['values'],query_IAT_target=hex(target),WIN32K_base=hex(winbase),
                      PTE=hex(pte),PDE=hex(pde),supervisor_only=not bool(pte&4 and pde&4),writable=bool(pte&2 and pde&2),activated_detours=0))
                except (AssertionError,ValueError,struct.error):continue
    assert mappings and all(m['supervisor_only'] and m['writable'] for m in mappings)
    result=dict(status='PASS_QUERY_EXECUTED_DURING_REAL_DRIVER_INITIALIZATION',source_VGA_sha256=manifest['sha256'],guest_RAM_sha256=hashlib.sha256(ram).hexdigest(),
      matches=mappings,all_stub_copies=hits,actual_WIN32K_call_resolved=True,BOOL_success=1,active_processors=1,CPU_level=5,original_native_route_retained=True,
      scope='Exact WinChip2A recovery control. Does not certify a Windows386 boot or SMP hardware.',production_promoted=False)
    (OUT/'runtime-query.json').write_text(json.dumps(result,indent=2));print('REAL ENGQUERY INITIALIZATION PASS',mappings,flush=True)

if __name__=='__main__':main()
