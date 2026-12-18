"""Passive non-PAE snapshot reads under an exact, explicitly qualified kernel.

No demand paging, guest writes or inferred zero pages. Unsupported PTE classes
are unavailable data, never fabricated bytes. Contracts do not cross kernels.
"""
import hashlib,json,struct
from perf_storage_v59 import R,OUT,sha
KERNEL='edab541dd609761620ae407d0275887203c9ea0a12f02e410ea77e6799dfa48e'
CONTRACTS={KERNEL:dict(id='NT5-2195-repaired-PE32-v58',mode='non-PAE',pagefile_shift=12,pagefile_index_mask=15,prototype_mask=0x400,transition_mask=0x800,large_pages=False,paged_out_page_tables=False)}

class Unavailable(ValueError):pass

class Snapshot:
    def __init__(self,ram,pagefiles,*,kernel_SHA256,RAM_SHA256,pagefile_SHA256,capture_id):
        if kernel_SHA256 not in CONTRACTS:raise Unavailable('Unqualified exact kernel')
        if hashlib.sha256(ram).hexdigest()!=RAM_SHA256:raise Unavailable('RAM identity mismatch')
        if not capture_id or set(pagefiles)!=set(pagefile_SHA256):raise Unavailable('Unbound capture or pagefiles')
        for i,b in pagefiles.items():
            if not isinstance(i,int) or not 0<=i<=15 or hashlib.sha256(b).hexdigest()!=pagefile_SHA256[i]:raise Unavailable('Pagefile identity mismatch')
        self.ram=ram;self.files=pagefiles;self.contract=CONTRACTS[kernel_SHA256];self.capture_id=capture_id;self.observations=[]
    def u32(self,at):
        if at<0 or at+4>len(self.ram):raise Unavailable('Page-table location outside captured RAM')
        return struct.unpack_from('<I',self.ram,at)[0]
    def page(self,cr3,va):
        if cr3&0xfff or not 0<=va<=0xffffffff:raise Unavailable('Invalid CR3 or virtual address')
        pde=self.u32(cr3+(va>>22)*4)
        if not pde&1:raise Unavailable('Absent PDE: paged-out page tables not qualified')
        if pde&0x80:raise Unavailable('Large-page/PSE contract not qualified')
        pte_at=(pde&0xfffff000)+((va>>12)&1023)*4;pte=self.u32(pte_at)
        if pte&1:backing=self.ram;offset=(pte&0xfffff000)+(va&4095);kind='RAM'
        else:
            if pte&0xc00:raise Unavailable('Prototype or transition PTE is not a software pagefile PTE')
            index=(pte>>1)&15;page=pte>>12
            if not page:raise Unavailable('Demand-zero/free/unsupported PTE; bytes not synthesized')
            if index not in self.files:raise Unavailable('Pagefile index not captured')
            backing=self.files[index];offset=(page<<12)+(va&4095);kind='PAGEFILE '+str(index)
        if offset-(va&4095)+4096>len(backing):raise Unavailable('Backing page outside captured extent')
        return backing,offset,dict(VA=va,PDE=pde,PTE=pte,PTE_physical=pte_at,backing=kind,offset=offset)
    def read(self,cr3,va,n):
        if n<0 or not 0<=va<=0xffffffff or va+n>0x100000000:raise Unavailable('Wrapping or negative range')
        out=bytearray();trace=[]
        while n:
            data,off,event=self.page(cr3,va);count=min(n,4096-(va&4095));out.extend(data[off:off+count]);event['bytes']=count;trace.append(event);va+=count;n-=count
        self.observations.extend(trace);return bytes(out)

def pilot():
    from recover_windows_v57x import FAT16,O
    protected=R/'reports/performance-v58/protected-am386-explorer';cert=json.loads((protected/'MILESTONE-VERIFIED.json').read_text());proof=json.loads((protected/'VGA-verified-RAM-pagefile.json').read_text())
    assert cert['simultaneous_capture'] and sha(protected/'VGA-verified-RAM-pagefile.json')==cert['VGA_attestation_SHA256'] and sha(O/'kernel-source.exe')==KERNEL
    # Reuse the freshly packed, SHA-verified protected source identity. The disk
    # itself stays protected; no live disk or stale pagefile is admitted here.
    packed=json.loads((OUT/'storage/am386-checkpoint.json').read_text());assert packed['SHA256']==cert['disk_SHA256']
    ram=(protected/'observed-guest-ram.bin').read_bytes();fs=FAT16(protected/'disk.img')
    try:pagefile=fs.content('/PAGEFILE.SYS')
    finally:fs.close()
    snapshot=Snapshot(ram,{0:pagefile},kernel_SHA256=KERNEL,RAM_SHA256=cert['RAM_SHA256'],pagefile_SHA256={0:proof['pagefile_sha256']},capture_id=sha(protected/'MILESTONE-VERIFIED.json'))
    m=json.loads((O/'engquery/manifest.json').read_text());hits=[]
    for observation in proof['session_observations']:
        if not observation['all_thirteen_match']:continue
        cr3=int(observation['CR3'],16);base=int(observation['VGA_base'],16)
        assert snapshot.read(cr3,base+m['stub_RVA'],len(bytes.fromhex(m['stub_hex'])))==bytes.fromhex(m['stub_hex'])
        state=list(struct.unpack('<4I',snapshot.read(cr3,base+m['state_RVA'],16)));assert state==[1,1,3,1]
        for site in observation['sites']:assert snapshot.read(cr3,base+site['RVA'],len(bytes.fromhex(site['expected'])))==bytes.fromhex(site['expected'])
        hits.append(dict(CR3=cr3,base=base,state=state,sites=13))
    assert hits
    out=OUT/'pagefile';out.mkdir(exist_ok=True);report=dict(status='PASS_EXACT_NT5_SNAPSHOT',kernel_SHA256=KERNEL,contract=CONTRACTS[KERNEL],RAM_SHA256=cert['RAM_SHA256'],disk_SHA256=cert['disk_SHA256'],pagefile_SHA256=proof['pagefile_sha256'],capture_id=snapshot.capture_id,matches=hits,reads=snapshot.observations,guest_writes=False,other_kernels_qualified=[],limitations=['No prototype, transition, demand-zero, PSE, PAE or paged-out page-table support','Requires coherent stopped RAM and pagefiles from the same capture; hashes alone do not establish chronology'])
    (out/'pilot.json').write_text(json.dumps(report,indent=2));print('PASSIVE PAGEFILE PILOT',len(hits),'VGA maps; 13 sites each',flush=True)

if __name__=='__main__':pilot()
