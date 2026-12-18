"""Structural evidence only. Never export file names or contents."""
from exchange import *
from collections import Counter
def sample(run,k):
    m,hashes=getmem(run,k);objtype=m.d(0x80477f68)
    assert m.name(objtype+0x40)=='File' and m.d(objtype+0x80)==0
    counts=Counter();seen=set();dig=hashlib.sha256()
    for pdi in range(512,1024):
        pd=m.u((m.cr3&~4095)+4*pdi)
        if not pd&1 or pd&128 or pd&~4095>=len(m.data):continue
        for pti in range(1024):
            pt=m.u((pd&~4095)+4*pti);pa=pt&~4095
            if not pt&1 or pa>=len(m.data):continue
            page=m.data[pa:pa+4096];where=-1
            while True:
                where=page.find(struct.pack('<I',objtype),where+1)
                if where<0:break
                if where%8:continue
                va=(pdi<<22)+(pti<<12)+where+16
                try:
                    head=m.read(va-24,24);n,handles,t=struct.unpack_from('<III',head)
                    kind,size,dev=struct.unpack('<HHI',m.read(va,8))
                    if kind!=5 or size not in (112,124) or not 0<n<0x80000000 or handles>n or dev<0x80000000:continue
                    dk,ds,ref,drv=struct.unpack('<HHII',m.read(dev,12))
                    if dk!=3 or ds<0xb8 or drv<0x80000000 or m.d(drv)!=0xa80004:continue
                    counts['structural_mappings']+=1
                    if not m.d(va+44)&2:continue
                    counts['synchronous_mappings']+=1
                    busy=va+68;pde=m.u((m.cr3&~4095)+4*(busy>>22))
                    if not pde&1 or pde&128:counts['unknown_pde']+=1;continue
                    pte=m.u((pde&~4095)+4*((busy>>12)&1023))
                    phys=(pte&~4095)+(busy&4095)
                    if phys in seen:counts['aliases']+=1;continue
                    good=(pde&0x9b)==3 and (pte&0x61b)==3 and (pde&pte&4)==0 and (phys<0xa0000 or 0x100000<=phys<len(m.data)) and busy%4==0
                    if not good:counts['outside_predicate']+=1;continue
                    seen.add(phys);val=m.d(busy)
                    counts['pass']+=1;counts['size_'+str(size)]+=1;counts['busy_'+(str(val) if val in (0,1) else 'other')]+=1
                    dig.update(struct.pack('<5I',va,pde,pte,phys,val))
                except ValueError:continue
    return dict(run=run,k=k,counts=dict(counts),metadata_hash=dig.hexdigest(),**hashes)
if __name__=='__main__':
    rows=[]
    for run,k in [(21,3),(13,2),(13,4)]:
        item=sample(run,k);print(item);rows.append(item)
    with (D/'mappings.json').open('x') as f:json.dump(rows,f,indent=2)
