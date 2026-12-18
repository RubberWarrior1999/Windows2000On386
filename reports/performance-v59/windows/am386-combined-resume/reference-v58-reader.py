"""Session-aware, read-only VGA observations; missing pages are explicit."""
import json,struct,hashlib,sys
from recover_windows_v57x import R,O,FAT16
from investigate_boot_v58 import OUT
def main(label):
    folder=R/'reports'/label;b=json.loads((folder/'result.json').read_text());ram=(folder/'guest-ram.bin').read_bytes();root=int(b['CR3'],16);u=lambda a:struct.unpack_from('<I',ram,a)[0]
    disk=OUT/'windows'/label.removeprefix('v58-')/'vm/disk.img';pagefile=b''
    if disk.exists():
        fs=FAT16(disk)
        try:
            pages=[p for p in fs.files if p.endswith('/PAGEFILE.SYS')]
            if pages==['/PAGEFILE.SYS']:pagefile=fs.content(pages[0])
        finally:fs.close()
    def translate(cr3,va):
        pd=u((cr3&~4095)+(va>>22)*4)
        if not pd&1:raise ValueError('PDE absent')
        if pd&128:return ram,(pd&0xffc00000)+(va&0x3fffff)
        pt=u((pd&~4095)+((va>>12)&1023)*4)
        if not pt&1:
            if pagefile and pt&0xc01==0 and (pt>>1)&15==0 and pt>>12 and (pt&~4095)+4096<=len(pagefile):return pagefile,(pt&~4095)+(va&4095)
            raise ValueError('PTE absent or unsupported backing')
        return ram,(pt&~4095)+(va&4095)
    def read(cr3,va,n):
        out=bytearray()
        while n:
            backing,pa=translate(cr3,va);count=min(n,4096-(va&4095));chunk=backing[pa:pa+count]
            if len(chunk)!=count:raise ValueError('Physical RAM absent')
            out+=chunk;va+=count;n-=count
        return bytes(out)
    roots={root:['captured CPU']}
    for p in b.get('processes',[]):
        try:
            dtb=int.from_bytes(read(root,int(p['eprocess'],16)+0x18,4),'little')
            if dtb and dtb%4096==0 and dtb+4096<=len(ram):roots.setdefault(dtb,[]).append(p['name'])
        except (ValueError,struct.error):pass
    m=json.loads((O/'engquery/manifest.json').read_text());stub=bytes.fromhex(m['stub_hex']);physical=[];at=0
    while True:
        at=ram.find(stub,at)
        if at<0:break
        physical.append(dict(stub_PA=at,state=list(struct.unpack_from('<4I',ram,at-32))));at+=1
    paged=[];at=0
    while pagefile:
        at=pagefile.find(stub,at)
        if at<0:break
        paged.append(dict(stub_PA=at,state=list(struct.unpack_from('<4I',pagefile,at-32)),backing='PAGEFILE.SYS index0'));at+=1
    graphics=json.loads((R/'installer-v41/graphics.json').read_text());plans=next(x for x in graphics['modules'] if x['module']=='vga.dll')['selected'];observations=[]
    for h in physical+paged:
        statepa=h['stub_PA']-32;page=statepa&~4095
        for dtb,processes in roots.items():
            for d in range(512,1024):
                pd=u(dtb+d*4)
                if not pd&1 or pd&128 or (pd&~4095)+4096>len(ram):continue
                for t in range(1024):
                    pt=u((pd&~4095)+t*4)
                    if 'backing' in h:
                        if pt&0xc01 or (pt>>1)&15 or pt&~4095!=page:continue
                    elif pt&0xfffff001!=page|1:continue
                    stateva=(d<<22)+(t<<12)+(statepa&4095);base=stateva-m['state_RVA'];sites=[];errors=[]
                    try:assert read(dtb,base+m['stub_RVA'],len(stub))==stub
                    except (ValueError,AssertionError,struct.error):continue
                    for n,p in enumerate(plans):
                        size=p.get('patch_size',p['window_size']);expected=(b'\xe9'+struct.pack('<I',(p['thunk_rva']-p['rva']-5)&0xffffffff)+b'\x90'*(size-5)) if h['state']==[1,1,3,1] else bytes.fromhex(p['window_bytes'])[:size]
                        try:
                            actual=read(dtb,base+p['rva'],size);flag=read(dtb,base+0x15b00+n,1)[0]
                            sites.append(dict(RVA=p['rva'],actual=actual.hex(),expected=expected.hex(),flag=flag,matches=actual==expected))
                        except (ValueError,struct.error) as e:sites.append(dict(RVA=p['rva'],unavailable=str(e),matches=False))
                    try:
                        target=int.from_bytes(read(dtb,base+m['query_IAT_RVA'],4),'little');query=dict(target=hex(target),prefix=read(dtb,target,9).hex())
                    except (ValueError,struct.error) as e:query=dict(unavailable=str(e))
                    try:header=read(dtb,base,2).hex()
                    except (ValueError,struct.error) as e:header=str(e)
                    observations.append(dict(CR3=hex(dtb),processes=processes,VGA_base=hex(base),state=h['state'],state_backing=h.get('backing','RAM'),MZ_or_unavailable=header,query=query,sites=sites,all_thirteen_match=len(sites)==13 and all(s['matches'] for s in sites)))
    out=OUT/'runtime';out.mkdir(exist_ok=True);report=dict(label=label,frozen=b.get('stopped_snapshot',False),physical_exact_stub_observations=physical,pagefile_exact_stub_observations=paged,pagefile_sha256=hashlib.sha256(pagefile).hexdigest() if pagefile else None,pagefile_scope='Only nonpresent nonprototype nontransition 32-bit software PTE, pagefile index0, single PAGEFILE.SYS, bounded offset; exact known stub independently checked. No generic XP/PAE certificate.',session_observations=observations,all_thirteen_match=any(o['all_thirteen_match'] for o in observations),production_promoted=False)
    (out/(label+'-VGA-sessions.json')).write_text(json.dumps(report,indent=2));print(label,'states',[h['state'] for h in physical],'maps',len(observations),'all13',report['all_thirteen_match'],flush=True)
if __name__=='__main__':main(sys.argv[1])
