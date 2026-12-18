"""Native SFC code fingerprints and globals through the retained owned reader."""
import argparse,json
from perf_storage_v59 import R,OUT as OLD,sha
from owned_transition_v60 import OwnedMemory
from build_sfc_trace_v59 import SOURCE,pefile
def main():
    a=argparse.ArgumentParser();a.add_argument('label');a.add_argument('--suffix',default='');args=a.parse_args();assert all(c.isalnum() or c=='-' for c in args.suffix);rt=R/'reports'/args.label;case=OLD/'windows'/args.label.removeprefix('perf-');result=json.loads((rt/'result.json').read_text());assert result['stopped_snapshot'];assert sha(SOURCE)=='6088929b5e68c3bfb1961a724b7c5d9cbd2b95986dd0bdf807a736d5a4ddc8d6'
    ram=(rt/'guest-ram.bin').read_bytes();pf=(case/'PAGEFILE.raw').read_bytes();cr3=int(result['CR3'],16);k=OwnedMemory(ram,cr3,pf,cr3);proc=next(p for p in result['processes'] if p['name'].lower()=='winlogon.exe');ep=int(proc['eprocess'],16);assert k.d(ep+0x9c)==proc['pid'];mem=OwnedMemory(ram,k.d(ep+0x18),pf,cr3,eprocess=ep);head=mem.d(k.d(ep+0x1b0)+12)+12;at=mem.d(head);seen=set();base=None
    while at!=head:
        assert at not in seen and len(seen)<128;seen.add(at)
        if mem.name(at+0x2c).lower()=='sfc.dll':base=mem.d(at+0x18);break
        at=mem.d(at)
    assert base is not None;pe=pefile.PE(str(SOURCE));pe.relocate_image(base);chunks=[];iat=pe.OPTIONAL_HEADER.DATA_DIRECTORY[12];iat_range=range(iat.VirtualAddress,iat.VirtualAddress+iat.Size)
    for section in pe.sections:
        if not section.Characteristics&0x20000000:continue
        for rva in range(section.VirtualAddress,section.VirtualAddress+min(section.Misc_VirtualSize,section.SizeOfRawData),256):
            size=min(256,section.VirtualAddress+min(section.Misc_VirtualSize,section.SizeOfRawData)-rva);item=dict(RVA=rva,size=size)
            try:
                actual=mem.read(base+rva,size);reference=pe.get_data(rva,size)
                item['raw_matches']=actual==reference;item['excluded_loader_IAT_bytes']=sum(rva+j in iat_range for j in range(size))
                item['non_IAT_difference_offsets']=[j for j,(x,y) in enumerate(zip(actual,reference)) if x!=y and rva+j not in iat_range]
                item['matches_native_relocated_source']=not item['non_IAT_difference_offsets']
            except ValueError as exc:item['unavailable']=str(exc)
            chunks.append(item)
    globals={}
    for off in [0xd0d4,0x10a50,0x10a64,0x101d4,0x101d8,0x101e4,0x10a60,0xf90c]:
        try:globals[hex(off)]=hex(mem.d(base+off))
        except ValueError as exc:globals[hex(off)]='UNAVAILABLE '+str(exc)
    report=dict(status='NATIVE_SFC_QUALIFIED_FROZEN_CODE_FINGERPRINTS',source_SHA256=sha(SOURCE),RAM_SHA256=sha(rt/'guest-ram.bin'),base=hex(base),globals=globals,code_chunks=chunks,matches=sum(x.get('matches_native_relocated_source',False) for x in chunks),differences=sum(x.get('matches_native_relocated_source') is False for x in chunks),unavailable=sum('unavailable' in x for x in chunks),ownership_reads=[x for x in mem.used if isinstance(x,dict)],initialization_complete=globals.get('0x10a50')=='0x1',SFC_protection_certificate=False,writer_identified=False,scope='Code chunks attest source identity where readable; absent pages are unavailable. A global flag is not proof of protection, watcher progress or trust decisions.')
    report.update(IAT_RVA=iat.VirtualAddress,IAT_size=iat.Size,IAT_targets_attested=False,scope=report['scope']+' The PE loader IAT is excluded from code equality, not attested by masking it. Raw comparison retained.')
    out=R/'reports/performance-v62'/('native-SFC-'+args.label+('-'+args.suffix if args.suffix else '')+'.json');assert not out.exists();out.write_text(json.dumps(report,indent=2));print({k:report[k] for k in ['matches','differences','unavailable','globals']})
if __name__=='__main__':main()
